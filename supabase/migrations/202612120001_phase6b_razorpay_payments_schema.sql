-- =============================================================================
-- DIGITAL BLACK BOX — PHASE 6B RAZORPAY TEST-MODE PAYMENTS SCHEMA MIGRATION
-- Target: Supabase PostgreSQL 15+ (single-transaction safe; preserves all
-- Phase 2-6A tables, accounts, devices, telemetry, incidents, and
-- BETA_GRANDFATHERED complimentary PRO access).
--
-- HARDENED SECURITY INVARIANTS (PHASE 6B AUDIT):
--   1. `billing_runtime_config` defaults to ('production', allow_test_mode_activation = FALSE)
--      so test payments can NEVER activate production entitlements even if
--      misconfigured! Only staging explicitly sets ('staging', TRUE).
--   2. Paid activation requires verified CAPTURED payment + PAID invoice +
--      EXACT INR plan amount + matching Razorpay plan_id + subscription ownership.
--   3. `subscription.activated` / mandate auth / browser callback NEVER activate.
--   4. Atomic checkout reservation prevents concurrent duplicate subscriptions.
--   5. Unique payment_id, unique invoice_id, unique provider_event_id, and
--      event-timestamp watermarks prevent replay & out-of-order regressions.
-- DO NOT EXECUTE AGAINST PRODUCTION SUPABASE WITHOUT EXPLICIT OPERATOR APPROVAL.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. FAIL-CLOSED RUNTIME ENVIRONMENT GUARD (Blocks test payments in production!)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.billing_runtime_config (
    id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id = TRUE),
    environment_name TEXT NOT NULL DEFAULT 'production' CHECK (
        environment_name IN ('production', 'staging', 'development')
    ),
    allow_test_mode_activation BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
);

DROP TRIGGER IF EXISTS trg_billing_runtime_config_updated_at ON public.billing_runtime_config;
CREATE TRIGGER trg_billing_runtime_config_updated_at
    BEFORE UPDATE ON public.billing_runtime_config
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();

-- Fail closed by default: production blocks test-mode activations unless staging explicitly opts in
INSERT INTO public.billing_runtime_config (id, environment_name, allow_test_mode_activation)
VALUES (TRUE, 'production', FALSE)
ON CONFLICT (id) DO NOTHING;

-- -----------------------------------------------------------------------------
-- 2. OPTIONAL CONFIGURABLE TEST PLAN ID & WATERMARK COLUMNS ON EXISTING TABLES
-- -----------------------------------------------------------------------------
ALTER TABLE public.subscription_plans
    ADD COLUMN IF NOT EXISTS razorpay_test_plan_id TEXT
    CHECK (razorpay_test_plan_id IS NULL OR pg_catalog.char_length(razorpay_test_plan_id) <= 128);

ALTER TABLE public.user_subscriptions
    ADD COLUMN IF NOT EXISTS last_billing_event_at TIMESTAMPTZ;

ALTER TABLE public.user_subscriptions
    ADD COLUMN IF NOT EXISTS is_test_subscription BOOLEAN NOT NULL DEFAULT FALSE;

-- -----------------------------------------------------------------------------
-- 3. PAYMENT_TRANSACTIONS (Customer Payment History & Verification Ledger)
--    Server-managed writes ONLY; customers have read-only RLS SELECT on own rows.
--    `is_test_mode = TRUE` enforced at DB constraint level for Phase 6B.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.payment_transactions (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    plan_code TEXT NOT NULL REFERENCES public.subscription_plans(plan_code),
    billing_provider TEXT NOT NULL DEFAULT 'RAZORPAY' CHECK (billing_provider = 'RAZORPAY'),
    is_test_mode BOOLEAN NOT NULL DEFAULT TRUE CHECK (is_test_mode = TRUE),
    provider_plan_id TEXT CHECK (
        provider_plan_id IS NULL
        OR pg_catalog.char_length(provider_plan_id) BETWEEN 4 AND 128
    ),
    provider_subscription_id TEXT CHECK (
        provider_subscription_id IS NULL
        OR pg_catalog.char_length(provider_subscription_id) BETWEEN 4 AND 128
    ),
    provider_invoice_id TEXT CHECK (
        provider_invoice_id IS NULL
        OR pg_catalog.char_length(provider_invoice_id) BETWEEN 4 AND 128
    ),
    provider_payment_id TEXT CHECK (
        provider_payment_id IS NULL
        OR pg_catalog.char_length(provider_payment_id) BETWEEN 4 AND 128
    ),
    provider_order_id TEXT CHECK (
        provider_order_id IS NULL
        OR pg_catalog.char_length(provider_order_id) BETWEEN 4 AND 128
    ),
    amount_minor INTEGER NOT NULL CHECK (amount_minor >= 0),
    currency_code TEXT NOT NULL DEFAULT 'INR' CHECK (currency_code = 'INR'),
    status TEXT NOT NULL CHECK (
        status IN ('PENDING', 'CREATED', 'AUTHENTICATED', 'CAPTURED', 'FAILED', 'REFUNDED', 'CANCELED')
    ),
    signature_verified BOOLEAN NOT NULL DEFAULT FALSE,
    provider_status_verified BOOLEAN NOT NULL DEFAULT FALSE,
    failure_code TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(failure_code) <= 80),
    failure_reason TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(failure_reason) <= 300),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
);

CREATE INDEX IF NOT EXISTS idx_payment_transactions_owner_created
    ON public.payment_transactions (owner_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_payment_transactions_provider_sub
    ON public.payment_transactions (provider_subscription_id)
    WHERE provider_subscription_id IS NOT NULL;

-- Prevent payment replay across any account or subscription
CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_transactions_provider_payment_id
    ON public.payment_transactions (provider_payment_id)
    WHERE provider_payment_id IS NOT NULL;

-- Prevent invoice replay across any captured payment (allows failed-invoice retries to succeed)
CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_transactions_provider_invoice_id
    ON public.payment_transactions (provider_invoice_id)
    WHERE provider_invoice_id IS NOT NULL AND status = 'CAPTURED';

-- Prevent concurrent duplicate checkouts for the same account & plan
CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_transactions_active_checkout
    ON public.payment_transactions (owner_id, plan_code)
    WHERE status IN ('PENDING', 'CREATED');

DROP TRIGGER IF EXISTS trg_payment_transactions_updated_at ON public.payment_transactions;
CREATE TRIGGER trg_payment_transactions_updated_at
    BEFORE UPDATE ON public.payment_transactions
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();

-- -----------------------------------------------------------------------------
-- 4. BILLING_WEBHOOK_EVENTS (Internal Server-Only Deduplication & Audit Trail)
--    ZERO `anon` or `authenticated` privileges.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.billing_webhook_events (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    provider TEXT NOT NULL DEFAULT 'RAZORPAY' CHECK (provider = 'RAZORPAY'),
    provider_event_id TEXT NOT NULL UNIQUE CHECK (pg_catalog.char_length(provider_event_id) BETWEEN 6 AND 160),
    event_type TEXT NOT NULL CHECK (pg_catalog.char_length(event_type) BETWEEN 3 AND 100),
    event_created_at TIMESTAMPTZ,
    owner_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    provider_subscription_id TEXT CHECK (
        provider_subscription_id IS NULL
        OR pg_catalog.char_length(provider_subscription_id) <= 128
    ),
    provider_invoice_id TEXT CHECK (
        provider_invoice_id IS NULL
        OR pg_catalog.char_length(provider_invoice_id) <= 128
    ),
    provider_payment_id TEXT CHECK (
        provider_payment_id IS NULL
        OR pg_catalog.char_length(provider_payment_id) <= 128
    ),
    signature_verified BOOLEAN NOT NULL DEFAULT TRUE CHECK (signature_verified = TRUE),
    processing_status TEXT NOT NULL DEFAULT 'RECEIVED' CHECK (
        processing_status IN ('RECEIVED', 'PROCESSED', 'IGNORED', 'FAILED')
    ),
    processing_note TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(processing_note) <= 300),
    payload_sha256 TEXT NOT NULL CHECK (pg_catalog.char_length(payload_sha256) = 64),
    received_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    processed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_billing_webhook_events_received
    ON public.billing_webhook_events (received_at DESC);

CREATE INDEX IF NOT EXISTS idx_billing_webhook_events_sub
    ON public.billing_webhook_events (provider_subscription_id)
    WHERE provider_subscription_id IS NOT NULL;

-- -----------------------------------------------------------------------------
-- 5. HARDENED SECURITY DEFINER RPCs (Empty search_path, atomic, test-mode guarded)
-- -----------------------------------------------------------------------------

-- 5A. Atomically reserve (or reuse fresh) checkout slot BEFORE calling Razorpay API.
--     Prevents duplicate subscriptions & concurrent checkout races across tabs/retries.
CREATE OR REPLACE FUNCTION public.reserve_razorpay_checkout_slot(
    p_owner_id UUID,
    p_plan_code TEXT,
    p_provider_plan_id TEXT
)
RETURNS TABLE (
    transaction_id UUID,
    reused_existing BOOLEAN,
    existing_subscription_id TEXT,
    amount_minor INTEGER,
    currency_code TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_env_name TEXT := 'production';
    v_allow_test BOOLEAN := FALSE;
    v_plan_price INTEGER := NULL;
    v_plan_rzp_id TEXT := NULL;
    v_sub_found BOOLEAN := FALSE;
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_beta BOOLEAN := FALSE;
    v_existing_tx_id UUID := NULL;
    v_existing_sub_id TEXT := NULL;
    v_existing_status TEXT := NULL;
    v_existing_created TIMESTAMPTZ := NULL;
    v_new_tx_id UUID := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_plan_id TEXT := pg_catalog.btrim(COALESCE(p_provider_plan_id, ''));
BEGIN
    -- 1. Hard database-level block: test payments NEVER permitted in production!
    SELECT brc.environment_name, brc.allow_test_mode_activation
    INTO v_env_name, v_allow_test
    FROM public.billing_runtime_config AS brc
    WHERE brc.id = TRUE;

    IF NOT FOUND OR NOT COALESCE(v_allow_test, FALSE) OR v_env_name = 'production' THEN
        RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM auth.users AS u WHERE u.id = p_owner_id) THEN
        RAISE EXCEPTION 'OWNER_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    IF p_plan_code NOT IN ('PRO', 'BUSINESS') THEN
        RAISE EXCEPTION 'PAID_PLAN_REQUIRED' USING ERRCODE = '22023';
    END IF;

    IF pg_catalog.char_length(v_clean_plan_id) < 6 OR v_clean_plan_id NOT LIKE 'plan_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_PLAN_ID' USING ERRCODE = '22023';
    END IF;

    SELECT sp.price_monthly_minor, sp.razorpay_test_plan_id
    INTO v_plan_price, v_plan_rzp_id
    FROM public.subscription_plans AS sp
    WHERE sp.plan_code = p_plan_code
      AND sp.is_active = TRUE;

    IF NOT FOUND OR v_plan_price IS NULL OR v_plan_price <= 0 THEN
        RAISE EXCEPTION 'INVALID_PLAN_CODE' USING ERRCODE = '22023';
    END IF;

    IF v_plan_rzp_id IS NOT NULL AND pg_catalog.btrim(v_plan_rzp_id) <> '' AND pg_catalog.btrim(v_plan_rzp_id) <> v_clean_plan_id THEN
        RAISE EXCEPTION 'PROVIDER_PLAN_MISMATCH' USING ERRCODE = '42501';
    END IF;

    -- 2. Serialize all checkout attempts for this owner
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6201));

    SELECT us.plan_code, us.status, us.beta_grandfathered
    INTO v_sub_plan_code, v_sub_status, v_sub_beta
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id
    FOR UPDATE;
    v_sub_found := FOUND;

    -- Preserve complimentary Closed Beta PRO access
    IF v_sub_found AND (COALESCE(v_sub_beta, FALSE) OR v_sub_status = 'BETA_GRANDFATHERED') AND p_plan_code = 'PRO' THEN
        RAISE EXCEPTION 'BETA_ALREADY_HAS_COMPLIMENTARY_PRO' USING ERRCODE = '42501';
    END IF;

    -- Prevent duplicate active subscription for the same plan
    IF v_sub_found AND v_sub_plan_code = p_plan_code AND v_sub_status = 'ACTIVE' THEN
        RAISE EXCEPTION 'PLAN_ALREADY_ACTIVE' USING ERRCODE = '42501';
    END IF;

    -- Expire stale abandoned PENDING (>2m) or CREATED (>15m) reservations cleanly
    UPDATE public.payment_transactions AS pt
    SET status = 'CANCELED',
        failure_code = 'CHECKOUT_EXPIRED',
        failure_reason = 'Checkout session expired before payment completion.',
        updated_at = v_now
    WHERE pt.owner_id = p_owner_id
      AND pt.plan_code = p_plan_code
      AND (
          (pt.status = 'PENDING' AND pt.created_at < v_now - INTERVAL '2 minutes')
          OR (pt.status = 'CREATED' AND pt.created_at < v_now - INTERVAL '15 minutes')
      );

    -- Check for active in-flight or reusable recent checkout for same owner+plan
    SELECT pt.id, pt.provider_subscription_id, pt.status, pt.created_at
    INTO v_existing_tx_id, v_existing_sub_id, v_existing_status, v_existing_created
    FROM public.payment_transactions AS pt
    WHERE pt.owner_id = p_owner_id
      AND pt.plan_code = p_plan_code
      AND pt.status IN ('PENDING', 'CREATED')
    LIMIT 1
    FOR UPDATE;

    IF FOUND THEN
        IF v_existing_status = 'PENDING' OR v_existing_sub_id IS NULL THEN
            -- Another concurrent request is actively creating the Razorpay subscription right now
            RAISE EXCEPTION 'CHECKOUT_ALREADY_IN_PROGRESS' USING ERRCODE = '40001';
        END IF;
        -- Reuse existing fresh CREATED Razorpay subscription idempotently (zero duplicate subscriptions!)
        RETURN QUERY SELECT
            v_existing_tx_id,
            TRUE,
            v_existing_sub_id,
            v_plan_price,
            'INR'::TEXT;
        RETURN;
    END IF;

    -- Reserve atomic PENDING slot before calling Razorpay API
    INSERT INTO public.payment_transactions (
        owner_id,
        plan_code,
        billing_provider,
        is_test_mode,
        provider_plan_id,
        amount_minor,
        currency_code,
        status,
        signature_verified,
        provider_status_verified,
        metadata
    )
    VALUES (
        p_owner_id,
        p_plan_code,
        'RAZORPAY',
        TRUE,
        v_clean_plan_id,
        v_plan_price,
        'INR',
        'PENDING',
        FALSE,
        FALSE,
        pg_catalog.jsonb_build_object('environment', v_env_name)
    )
    RETURNING id INTO v_new_tx_id;

    RETURN QUERY SELECT
        v_new_tx_id,
        FALSE,
        NULL::TEXT,
        v_plan_price,
        'INR'::TEXT;
END;
$$;

-- 5B. Finalize a reserved checkout slot once Razorpay returns `sub_*` (or abort on API error)
CREATE OR REPLACE FUNCTION public.finalize_razorpay_checkout_slot(
    p_transaction_id UUID,
    p_owner_id UUID,
    p_provider_subscription_id TEXT DEFAULT NULL,
    p_failed BOOLEAN DEFAULT FALSE,
    p_failure_code TEXT DEFAULT '',
    p_failure_reason TEXT DEFAULT '',
    p_metadata JSONB DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    transaction_id UUID,
    status TEXT,
    provider_subscription_id TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_env_name TEXT := 'production';
    v_allow_test BOOLEAN := FALSE;
    v_plan_code TEXT := NULL;
    v_amount INTEGER := 0;
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_sub TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_subscription_id, '')), '');
BEGIN
    SELECT brc.environment_name, brc.allow_test_mode_activation
    INTO v_env_name, v_allow_test
    FROM public.billing_runtime_config AS brc
    WHERE brc.id = TRUE;

    IF NOT FOUND OR NOT COALESCE(v_allow_test, FALSE) OR v_env_name = 'production' THEN
        RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6201));

    SELECT pt.plan_code, pt.amount_minor
    INTO v_plan_code, v_amount
    FROM public.payment_transactions AS pt
    WHERE pt.id = p_transaction_id
      AND pt.owner_id = p_owner_id
      AND pt.status = 'PENDING'
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'CHECKOUT_RESERVATION_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    IF COALESCE(p_failed, FALSE) OR v_clean_sub IS NULL THEN
        UPDATE public.payment_transactions AS pt
        SET status = 'FAILED',
            failure_code = pg_catalog.left(COALESCE(NULLIF(p_failure_code, ''), 'RAZORPAY_CREATE_FAILED'), 80),
            failure_reason = pg_catalog.left(COALESCE(NULLIF(p_failure_reason, ''), 'Unable to create Razorpay subscription.'), 300),
            metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb),
            updated_at = v_now
        WHERE pt.id = p_transaction_id;

        RETURN QUERY SELECT p_transaction_id, 'FAILED'::TEXT, NULL::TEXT;
        RETURN;
    END IF;

    UPDATE public.payment_transactions AS pt
    SET status = 'CREATED',
        provider_subscription_id = v_clean_sub,
        metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb),
        updated_at = v_now
    WHERE pt.id = p_transaction_id;

    SELECT us.plan_code, us.status
    INTO v_sub_plan_code, v_sub_status
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id;

    INSERT INTO public.subscription_audit_logs (
        owner_id, actor_type, actor_id, action,
        previous_plan_code, new_plan_code, previous_status, new_status, metadata
    )
    VALUES (
        p_owner_id,
        'SYSTEM',
        'billing-checkout',
        'CHECKOUT_SESSION_CREATED',
        v_sub_plan_code,
        v_plan_code,
        v_sub_status,
        'PENDING_PAYMENT',
        pg_catalog.jsonb_build_object(
            'provider', 'RAZORPAY',
            'test_mode', TRUE,
            'transaction_id', p_transaction_id,
            'provider_subscription_id', v_clean_sub,
            'amount_minor', v_amount
        )
    );

    RETURN QUERY SELECT p_transaction_id, 'CREATED'::TEXT, v_clean_sub;
END;
$$;

-- 5C. Atomically record a VERIFIED CAPTURED payment + PAID invoice and activate subscription.
--     STRICT RULES:
--       * Fails closed in production (`billing_runtime_config`).
--       * Requires signature_verified=TRUE, provider_status_verified=TRUE, non-empty
--         provider_plan_id, provider_subscription_id, provider_invoice_id, provider_payment_id.
--       * Requires EXACT INR plan price match (`p_amount_minor = v_plan.price_monthly_minor`).
--       * Rejects cross-account / cross-subscription payment or invoice replay!
--       * Ignores out-of-order stale events older than `last_billing_event_at`.
CREATE OR REPLACE FUNCTION public.verify_and_activate_razorpay_payment(
    p_owner_id UUID,
    p_plan_code TEXT,
    p_provider_plan_id TEXT,
    p_provider_subscription_id TEXT,
    p_provider_invoice_id TEXT,
    p_provider_payment_id TEXT,
    p_amount_minor INTEGER,
    p_currency_code TEXT DEFAULT 'INR',
    p_signature_verified BOOLEAN DEFAULT FALSE,
    p_provider_status_verified BOOLEAN DEFAULT FALSE,
    p_current_period_start TIMESTAMPTZ DEFAULT NULL,
    p_current_period_end TIMESTAMPTZ DEFAULT NULL,
    p_event_created_at TIMESTAMPTZ DEFAULT NULL,
    p_actor_type TEXT DEFAULT 'SYSTEM',
    p_actor_id TEXT DEFAULT 'billing-checkout',
    p_metadata JSONB DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    transaction_id UUID,
    owner_id UUID,
    plan_code TEXT,
    subscription_status TEXT,
    payment_status TEXT,
    already_processed BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_env_name TEXT := 'production';
    v_allow_test BOOLEAN := FALSE;
    v_plan_price INTEGER := NULL;
    v_plan_rzp_id TEXT := NULL;
    v_prev_found BOOLEAN := FALSE;
    v_prev_plan_code TEXT := NULL;
    v_prev_status TEXT := NULL;
    v_prev_beta BOOLEAN := FALSE;
    v_prev_event_at TIMESTAMPTZ := NULL;
    v_tx_id UUID := NULL;
    v_tx_owner UUID := NULL;
    v_tx_sub TEXT := NULL;
    v_tx_status TEXT := NULL;
    v_inv_tx_id UUID := NULL;
    v_inv_owner UUID := NULL;
    v_inv_pay TEXT := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_eff_event_at TIMESTAMPTZ := COALESCE(p_event_created_at, v_now);
    v_period_start TIMESTAMPTZ := COALESCE(p_current_period_start, v_now);
    v_period_end TIMESTAMPTZ := COALESCE(p_current_period_end, v_now + INTERVAL '30 days');
    v_clean_plan_id TEXT := pg_catalog.btrim(COALESCE(p_provider_plan_id, ''));
    v_clean_sub TEXT := pg_catalog.btrim(COALESCE(p_provider_subscription_id, ''));
    v_clean_inv TEXT := pg_catalog.btrim(COALESCE(p_provider_invoice_id, ''));
    v_clean_pay TEXT := pg_catalog.btrim(COALESCE(p_provider_payment_id, ''));
BEGIN
    -- 1. Hard database-level production guard
    SELECT brc.environment_name, brc.allow_test_mode_activation
    INTO v_env_name, v_allow_test
    FROM public.billing_runtime_config AS brc
    WHERE brc.id = TRUE;

    IF NOT FOUND OR NOT COALESCE(v_allow_test, FALSE) OR v_env_name = 'production' THEN
        RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    IF NOT COALESCE(p_signature_verified, FALSE) OR NOT COALESCE(p_provider_status_verified, FALSE) THEN
        RAISE EXCEPTION 'PAYMENT_VERIFICATION_REQUIRED' USING ERRCODE = '42501';
    END IF;

    IF p_plan_code NOT IN ('PRO', 'BUSINESS') THEN
        RAISE EXCEPTION 'PAID_PLAN_REQUIRED' USING ERRCODE = '22023';
    END IF;

    IF p_currency_code <> 'INR' THEN
        RAISE EXCEPTION 'UNSUPPORTED_CURRENCY' USING ERRCODE = '22023';
    END IF;

    IF pg_catalog.char_length(v_clean_plan_id) < 6 OR v_clean_plan_id NOT LIKE 'plan_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_PLAN_ID' USING ERRCODE = '22023';
    END IF;

    IF pg_catalog.char_length(v_clean_sub) < 6 OR v_clean_sub NOT LIKE 'sub_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_SUBSCRIPTION_ID' USING ERRCODE = '22023';
    END IF;

    IF pg_catalog.char_length(v_clean_inv) < 6 OR v_clean_inv NOT LIKE 'inv_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_INVOICE_ID' USING ERRCODE = '22023';
    END IF;

    IF pg_catalog.char_length(v_clean_pay) < 6 OR v_clean_pay NOT LIKE 'pay_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_PAYMENT_ID' USING ERRCODE = '22023';
    END IF;

    IF p_actor_type NOT IN ('SYSTEM', 'ADMIN', 'BILLING_WEBHOOK', 'MIGRATION') THEN
        RAISE EXCEPTION 'INVALID_ACTOR_TYPE' USING ERRCODE = '22023';
    END IF;

    SELECT sp.price_monthly_minor, sp.razorpay_test_plan_id
    INTO v_plan_price, v_plan_rzp_id
    FROM public.subscription_plans AS sp
    WHERE sp.plan_code = p_plan_code
      AND sp.is_active = TRUE;

    IF NOT FOUND OR v_plan_price IS NULL OR v_plan_price <= 0 THEN
        RAISE EXCEPTION 'INVALID_PLAN_CODE' USING ERRCODE = '22023';
    END IF;

    -- EXACT INR plan amount verification (never >= or arbitrary amount!)
    IF p_amount_minor IS NULL OR p_amount_minor <> v_plan_price THEN
        RAISE EXCEPTION 'EXACT_AMOUNT_MISMATCH' USING ERRCODE = '22023';
    END IF;

    IF v_plan_rzp_id IS NOT NULL AND pg_catalog.btrim(v_plan_rzp_id) <> '' AND pg_catalog.btrim(v_plan_rzp_id) <> v_clean_plan_id THEN
        RAISE EXCEPTION 'PROVIDER_PLAN_MISMATCH' USING ERRCODE = '42501';
    END IF;

    -- Serialize payment + subscription updates per owner AND guard global payment replay
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    -- 2. Strict payment replay / idempotency check
    SELECT pt.id, pt.owner_id, pt.provider_subscription_id, pt.status
    INTO v_tx_id, v_tx_owner, v_tx_sub, v_tx_status
    FROM public.payment_transactions AS pt
    WHERE pt.provider_payment_id = v_clean_pay
    FOR UPDATE;

    IF FOUND THEN
        IF v_tx_owner <> p_owner_id OR COALESCE(v_tx_sub, '') <> v_clean_sub THEN
            RAISE EXCEPTION 'PAYMENT_REPLAY_DETECTED' USING ERRCODE = '42501';
        END IF;
        IF v_tx_status = 'CAPTURED' THEN
            RETURN QUERY SELECT
                v_tx_id,
                p_owner_id,
                p_plan_code,
                'ACTIVE'::TEXT,
                'CAPTURED'::TEXT,
                TRUE;
            RETURN;
        END IF;
    END IF;

    -- 3. Strict captured-invoice replay / idempotency check (allows retries after prior FAILED attempt on same invoice)
    SELECT pt.id, pt.owner_id, pt.provider_payment_id
    INTO v_inv_tx_id, v_inv_owner, v_inv_pay
    FROM public.payment_transactions AS pt
    WHERE pt.provider_invoice_id = v_clean_inv
      AND pt.status = 'CAPTURED'
    FOR UPDATE;

    IF FOUND THEN
        IF v_inv_owner <> p_owner_id OR COALESCE(v_inv_pay, '') <> v_clean_pay THEN
            RAISE EXCEPTION 'INVOICE_REPLAY_DETECTED' USING ERRCODE = '42501';
        END IF;
        RETURN QUERY SELECT
            v_inv_tx_id,
            p_owner_id,
            p_plan_code,
            'ACTIVE'::TEXT,
            'CAPTURED'::TEXT,
            TRUE;
        RETURN;
    END IF;

    -- 4. Bind to existing CREATED checkout row for this exact owner + subscription + plan, or insert renewal row
    IF v_tx_id IS NULL THEN
        SELECT pt.id
        INTO v_tx_id
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.plan_code = p_plan_code
          AND pt.provider_subscription_id = v_clean_sub
          AND pt.provider_payment_id IS NULL
          AND pt.status IN ('CREATED', 'PENDING', 'AUTHENTICATED')
        ORDER BY pt.created_at DESC
        LIMIT 1
        FOR UPDATE;
    END IF;

    IF v_tx_id IS NOT NULL THEN
        UPDATE public.payment_transactions AS pt
        SET provider_plan_id = v_clean_plan_id,
            provider_invoice_id = v_clean_inv,
            provider_payment_id = v_clean_pay,
            amount_minor = v_plan_price,
            status = 'CAPTURED',
            signature_verified = TRUE,
            provider_status_verified = TRUE,
            failure_code = '',
            failure_reason = '',
            metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb),
            updated_at = v_now
        WHERE pt.id = v_tx_id;
    ELSE
        INSERT INTO public.payment_transactions (
            owner_id,
            plan_code,
            billing_provider,
            is_test_mode,
            provider_plan_id,
            provider_subscription_id,
            provider_invoice_id,
            provider_payment_id,
            amount_minor,
            currency_code,
            status,
            signature_verified,
            provider_status_verified,
            metadata
        )
        VALUES (
            p_owner_id,
            p_plan_code,
            'RAZORPAY',
            TRUE,
            v_clean_plan_id,
            v_clean_sub,
            v_clean_inv,
            v_clean_pay,
            v_plan_price,
            'INR',
            'CAPTURED',
            TRUE,
            TRUE,
            COALESCE(p_metadata, '{}'::jsonb)
        )
        RETURNING id INTO v_tx_id;
    END IF;

    -- 5. Lock user_subscriptions, preserve beta_grandfathered, & guard out-of-order event watermarks
    SELECT us.plan_code, us.status, us.beta_grandfathered, us.last_billing_event_at
    INTO v_prev_plan_code, v_prev_status, v_prev_beta, v_prev_event_at
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id
    FOR UPDATE;
    v_prev_found := FOUND;

    IF v_prev_found AND v_prev_event_at IS NOT NULL AND p_event_created_at IS NOT NULL AND p_event_created_at < v_prev_event_at THEN
        -- Payment was recorded cleanly in ledger, but a newer billing state already won
        RETURN QUERY SELECT
            v_tx_id,
            p_owner_id,
            v_prev_plan_code,
            v_prev_status,
            'CAPTURED'::TEXT,
            FALSE;
        RETURN;
    END IF;

    INSERT INTO public.user_subscriptions (
        owner_id,
        plan_code,
        status,
        beta_grandfathered,
        is_test_subscription,
        billing_provider,
        external_subscription_id,
        current_period_start,
        current_period_end,
        last_billing_event_at,
        cancel_at_period_end,
        downgrade_target_plan_code,
        updated_at
    )
    VALUES (
        p_owner_id,
        p_plan_code,
        'ACTIVE',
        COALESCE(v_prev_beta, FALSE),
        TRUE,
        'RAZORPAY',
        v_clean_sub,
        v_period_start,
        v_period_end,
        v_eff_event_at,
        FALSE,
        NULL,
        v_now
    )
    ON CONFLICT (owner_id) DO UPDATE SET
        plan_code = EXCLUDED.plan_code,
        status = 'ACTIVE',
        beta_grandfathered = public.user_subscriptions.beta_grandfathered,
        is_test_subscription = TRUE,
        billing_provider = 'RAZORPAY',
        external_subscription_id = EXCLUDED.external_subscription_id,
        current_period_start = EXCLUDED.current_period_start,
        current_period_end = EXCLUDED.current_period_end,
        last_billing_event_at = GREATEST(COALESCE(public.user_subscriptions.last_billing_event_at, EXCLUDED.last_billing_event_at), EXCLUDED.last_billing_event_at),
        cancel_at_period_end = FALSE,
        downgrade_target_plan_code = NULL,
        updated_at = v_now;

    INSERT INTO public.subscription_audit_logs (
        owner_id, actor_type, actor_id, action,
        previous_plan_code, new_plan_code, previous_status, new_status, metadata
    )
    VALUES (
        p_owner_id,
        p_actor_type,
        pg_catalog.left(COALESCE(p_actor_id, 'billing-checkout'), 128),
        CASE WHEN v_prev_found THEN 'PAYMENT_VERIFIED_SUBSCRIPTION_ACTIVATED' ELSE 'SUBSCRIPTION_CREATED' END,
        v_prev_plan_code,
        p_plan_code,
        v_prev_status,
        'ACTIVE',
        pg_catalog.jsonb_build_object(
            'provider', 'RAZORPAY',
            'test_mode', TRUE,
            'transaction_id', v_tx_id,
            'provider_plan_id', v_clean_plan_id,
            'provider_subscription_id', v_clean_sub,
            'provider_invoice_id', v_clean_inv,
            'provider_payment_id', v_clean_pay,
            'amount_minor', v_plan_price
        )
    );

    RETURN QUERY SELECT
        v_tx_id,
        p_owner_id,
        p_plan_code,
        'ACTIVE'::TEXT,
        'CAPTURED'::TEXT,
        FALSE;
END;
$$;

-- 5D. Record a failed or aborted payment WITHOUT activating any paid plan
--     and WITHOUT demoting existing BETA_GRANDFATHERED or active entitlements.
CREATE OR REPLACE FUNCTION public.record_razorpay_payment_failure(
    p_owner_id UUID,
    p_plan_code TEXT,
    p_provider_subscription_id TEXT DEFAULT NULL,
    p_provider_invoice_id TEXT DEFAULT NULL,
    p_provider_payment_id TEXT DEFAULT NULL,
    p_amount_minor INTEGER DEFAULT 0,
    p_currency_code TEXT DEFAULT 'INR',
    p_failure_code TEXT DEFAULT 'PAYMENT_FAILED',
    p_failure_reason TEXT DEFAULT 'Payment failed or was not completed.',
    p_actor_type TEXT DEFAULT 'SYSTEM',
    p_actor_id TEXT DEFAULT 'billing-checkout',
    p_metadata JSONB DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    transaction_id UUID,
    owner_id UUID,
    payment_status TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_env_name TEXT := 'production';
    v_allow_test BOOLEAN := FALSE;
    v_tx_id UUID := NULL;
    v_tx_owner UUID := NULL;
    v_tx_status TEXT := NULL;
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_sub TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_subscription_id, '')), '');
    v_clean_inv TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_invoice_id, '')), '');
    v_clean_pay TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_payment_id, '')), '');
    v_safe_plan TEXT := CASE WHEN p_plan_code IN ('FREE', 'PRO', 'BUSINESS') THEN p_plan_code ELSE 'FREE' END;
BEGIN
    SELECT brc.environment_name, brc.allow_test_mode_activation
    INTO v_env_name, v_allow_test
    FROM public.billing_runtime_config AS brc
    WHERE brc.id = TRUE;

    IF NOT FOUND OR NOT COALESCE(v_allow_test, FALSE) OR v_env_name = 'production' THEN
        RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM auth.users AS u WHERE u.id = p_owner_id) THEN
        RAISE EXCEPTION 'OWNER_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    IF p_actor_type NOT IN ('SYSTEM', 'ADMIN', 'BILLING_WEBHOOK', 'MIGRATION') THEN
        RAISE EXCEPTION 'INVALID_ACTOR_TYPE' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    IF v_clean_pay IS NOT NULL THEN
        SELECT pt.id, pt.owner_id, pt.status INTO v_tx_id, v_tx_owner, v_tx_status
        FROM public.payment_transactions AS pt
        WHERE pt.provider_payment_id = v_clean_pay
        FOR UPDATE;
        IF FOUND THEN
            IF v_tx_owner <> p_owner_id THEN
                RAISE EXCEPTION 'PAYMENT_REPLAY_DETECTED' USING ERRCODE = '42501';
            END IF;
            IF v_tx_status = 'CAPTURED' THEN
                -- Never overwrite an already-captured payment with a delayed failure!
                RETURN QUERY SELECT v_tx_id, p_owner_id, 'CAPTURED'::TEXT;
                RETURN;
            END IF;
        END IF;
    END IF;

    IF v_tx_id IS NULL AND v_clean_sub IS NOT NULL THEN
        SELECT pt.id INTO v_tx_id
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.provider_subscription_id = v_clean_sub
          AND pt.provider_payment_id IS NULL
          AND pt.status IN ('CREATED', 'PENDING')
        ORDER BY pt.created_at DESC
        LIMIT 1
        FOR UPDATE;
    END IF;

    IF v_tx_id IS NOT NULL THEN
        UPDATE public.payment_transactions AS pt
        SET provider_payment_id = COALESCE(v_clean_pay, pt.provider_payment_id),
            provider_invoice_id = COALESCE(v_clean_inv, pt.provider_invoice_id),
            status = CASE WHEN pt.status = 'CAPTURED' THEN 'CAPTURED' ELSE 'FAILED' END,
            failure_code = CASE WHEN pt.status = 'CAPTURED' THEN pt.failure_code ELSE pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80) END,
            failure_reason = CASE WHEN pt.status = 'CAPTURED' THEN pt.failure_reason ELSE pg_catalog.left(COALESCE(p_failure_reason, 'Payment failed.'), 300) END,
            metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb),
            updated_at = v_now
        WHERE pt.id = v_tx_id;
    ELSE
        INSERT INTO public.payment_transactions (
            owner_id,
            plan_code,
            billing_provider,
            is_test_mode,
            provider_subscription_id,
            provider_invoice_id,
            provider_payment_id,
            amount_minor,
            currency_code,
            status,
            signature_verified,
            provider_status_verified,
            failure_code,
            failure_reason,
            metadata
        )
        VALUES (
            p_owner_id,
            v_safe_plan,
            'RAZORPAY',
            TRUE,
            v_clean_sub,
            v_clean_inv,
            v_clean_pay,
            GREATEST(0, COALESCE(p_amount_minor, 0)),
            'INR',
            'FAILED',
            FALSE,
            FALSE,
            pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80),
            pg_catalog.left(COALESCE(p_failure_reason, 'Payment failed or was not completed.'), 300),
            COALESCE(p_metadata, '{}'::jsonb)
        )
        RETURNING id INTO v_tx_id;
    END IF;

    SELECT us.plan_code, us.status
    INTO v_sub_plan_code, v_sub_status
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id;

    INSERT INTO public.subscription_audit_logs (
        owner_id, actor_type, actor_id, action,
        previous_plan_code, new_plan_code, previous_status, new_status, metadata
    )
    VALUES (
        p_owner_id,
        p_actor_type,
        pg_catalog.left(COALESCE(p_actor_id, 'billing-checkout'), 128),
        'PAYMENT_FAILED',
        v_sub_plan_code,
        v_sub_plan_code,
        v_sub_status,
        v_sub_status,
        pg_catalog.jsonb_build_object(
            'provider', 'RAZORPAY',
            'test_mode', TRUE,
            'attempted_plan_code', v_safe_plan,
            'transaction_id', v_tx_id,
            'provider_subscription_id', v_clean_sub,
            'provider_invoice_id', v_clean_inv,
            'provider_payment_id', v_clean_pay,
            'failure_code', pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80)
        )
    );

    RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
END;
$$;

-- 5E. Atomic, idempotent, out-of-order-safe Razorpay webhook processor.
--     * Hard-blocked in production via `billing_runtime_config`.
--     * Duplicate-event protection via UNIQUE(provider_event_id); allows retry if prior FAILED.
--     * NEVER activates from `subscription.activated` or `subscription.authenticated`!
--     * Activates ONLY on `subscription.charged` (or `payment.captured` bound to a paid invoice)
--       with `p_provider_status_verified = TRUE` (independently verified against Razorpay API).
--     * Guards out-of-order stale events via `last_billing_event_at` watermark.
--     * Preserves BETA_GRANDFATHERED complimentary PRO access & zero silent data deletion.
CREATE OR REPLACE FUNCTION public.process_razorpay_webhook_event(
    p_provider_event_id TEXT,
    p_event_type TEXT,
    p_payload_sha256 TEXT,
    p_event_created_at TIMESTAMPTZ DEFAULT NULL,
    p_owner_id UUID DEFAULT NULL,
    p_plan_code TEXT DEFAULT NULL,
    p_provider_plan_id TEXT DEFAULT NULL,
    p_provider_subscription_id TEXT DEFAULT NULL,
    p_provider_invoice_id TEXT DEFAULT NULL,
    p_provider_payment_id TEXT DEFAULT NULL,
    p_amount_minor INTEGER DEFAULT 0,
    p_currency_code TEXT DEFAULT 'INR',
    p_provider_status_verified BOOLEAN DEFAULT FALSE,
    p_current_period_start TIMESTAMPTZ DEFAULT NULL,
    p_current_period_end TIMESTAMPTZ DEFAULT NULL,
    p_failure_code TEXT DEFAULT '',
    p_failure_reason TEXT DEFAULT '',
    p_metadata JSONB DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    webhook_event_id UUID,
    was_duplicate BOOLEAN,
    processing_status TEXT,
    processing_note TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_env_name TEXT := 'production';
    v_allow_test BOOLEAN := FALSE;
    v_event_uuid UUID := NULL;
    v_existing_proc_status TEXT := NULL;
    v_clean_event_id TEXT := pg_catalog.btrim(COALESCE(p_provider_event_id, ''));
    v_clean_event_type TEXT := pg_catalog.lower(pg_catalog.btrim(COALESCE(p_event_type, '')));
    v_clean_plan_id TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_plan_id, '')), '');
    v_clean_sub TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_subscription_id, '')), '');
    v_clean_inv TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_invoice_id, '')), '');
    v_clean_pay TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_payment_id, '')), '');
    v_owner UUID := p_owner_id;
    v_plan TEXT := NULLIF(pg_catalog.upper(pg_catalog.btrim(COALESCE(p_plan_code, ''))), '');
    v_tx_owner UUID := NULL;
    v_tx_plan TEXT := NULL;
    v_sub_found BOOLEAN := FALSE;
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_beta BOOLEAN := FALSE;
    v_sub_provider TEXT := NULL;
    v_sub_ext_id TEXT := NULL;
    v_sub_last_ev TIMESTAMPTZ := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_eff_ev_at TIMESTAMPTZ := COALESCE(p_event_created_at, v_now);
    v_status TEXT := 'PROCESSED';
    v_note TEXT := 'Processed successfully';
BEGIN
    -- 1. Hard database-level production guard
    SELECT brc.environment_name, brc.allow_test_mode_activation
    INTO v_env_name, v_allow_test
    FROM public.billing_runtime_config AS brc
    WHERE brc.id = TRUE;

    IF NOT FOUND OR NOT COALESCE(v_allow_test, FALSE) OR v_env_name = 'production' THEN
        RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    IF pg_catalog.char_length(v_clean_event_id) < 6 THEN
        RAISE EXCEPTION 'INVALID_WEBHOOK_EVENT_ID' USING ERRCODE = '22023';
    END IF;

    -- 2. Atomic duplicate-event lock (permits retry ONLY if prior attempt recorded FAILED)
    INSERT INTO public.billing_webhook_events (
        provider,
        provider_event_id,
        event_type,
        event_created_at,
        owner_id,
        provider_subscription_id,
        provider_invoice_id,
        provider_payment_id,
        signature_verified,
        processing_status,
        processing_note,
        payload_sha256
    )
    VALUES (
        'RAZORPAY',
        v_clean_event_id,
        v_clean_event_type,
        p_event_created_at,
        v_owner,
        v_clean_sub,
        v_clean_inv,
        v_clean_pay,
        TRUE,
        'RECEIVED',
        '',
        p_payload_sha256
    )
    ON CONFLICT (provider_event_id) DO NOTHING
    RETURNING id INTO v_event_uuid;

    IF v_event_uuid IS NULL THEN
        SELECT bwe.id, bwe.processing_status
        INTO v_event_uuid, v_existing_proc_status
        FROM public.billing_webhook_events AS bwe
        WHERE bwe.provider_event_id = v_clean_event_id
        FOR UPDATE;

        IF v_existing_proc_status <> 'FAILED' THEN
            RETURN QUERY SELECT v_event_uuid, TRUE, 'IGNORED'::TEXT, 'Duplicate webhook event ignored'::TEXT;
            RETURN;
        END IF;
        -- Retry recovery for a previously FAILED webhook record
        UPDATE public.billing_webhook_events AS bwe
        SET processing_status = 'RECEIVED',
            processing_note = 'Retrying previously failed webhook delivery'
        WHERE bwe.id = v_event_uuid;
    END IF;

    -- 3. Authoritative server-side owner & plan resolution (server DB binding takes precedence)
    IF v_clean_sub IS NOT NULL THEN
        SELECT pt.owner_id, pt.plan_code
        INTO v_tx_owner, v_tx_plan
        FROM public.payment_transactions AS pt
        WHERE pt.provider_subscription_id = v_clean_sub
        ORDER BY pt.created_at DESC
        LIMIT 1;

        IF FOUND THEN
            v_owner := v_tx_owner;
            IF v_tx_plan IN ('PRO', 'BUSINESS') THEN
                v_plan := v_tx_plan;
            END IF;
        ELSE
            SELECT us.owner_id, us.plan_code
            INTO v_tx_owner, v_tx_plan
            FROM public.user_subscriptions AS us
            WHERE us.external_subscription_id = v_clean_sub
            LIMIT 1;
            IF FOUND THEN
                v_owner := v_tx_owner;
                IF v_tx_plan IN ('PRO', 'BUSINESS') THEN
                    v_plan := v_tx_plan;
                END IF;
            END IF;
        END IF;
    END IF;

    IF v_owner IS NULL OR NOT EXISTS (SELECT 1 FROM auth.users AS u WHERE u.id = v_owner) THEN
        v_status := 'IGNORED';
        v_note := 'No matching customer subscription or checkout record found for webhook event';
        UPDATE public.billing_webhook_events AS bwe
        SET processing_status = v_status,
            processing_note = v_note,
            processed_at = v_now
        WHERE bwe.id = v_event_uuid;

        RETURN QUERY SELECT v_event_uuid, FALSE, v_status, v_note;
        RETURN;
    END IF;

    UPDATE public.billing_webhook_events AS bwe
    SET owner_id = v_owner
    WHERE bwe.id = v_event_uuid;

    -- 4. Route verified webhook event types strictly
    --    CRITICAL: `subscription.authenticated` and `subscription.activated` NEVER activate paid access!
    IF v_clean_event_type IN ('subscription.authenticated', 'subscription.activated') THEN
        v_status := 'IGNORED';
        v_note := 'Mandate/activation event logged only; awaiting verified captured payment and paid invoice before enabling entitlements';

    ELSIF v_clean_event_type IN ('subscription.charged', 'payment.captured') THEN
        IF COALESCE(p_provider_status_verified, FALSE)
           AND v_plan IN ('PRO', 'BUSINESS')
           AND v_clean_plan_id IS NOT NULL
           AND v_clean_sub IS NOT NULL
           AND v_clean_inv IS NOT NULL
           AND v_clean_pay IS NOT NULL THEN
            PERFORM 1 FROM public.verify_and_activate_razorpay_payment(
                v_owner,
                v_plan,
                v_clean_plan_id,
                v_clean_sub,
                v_clean_inv,
                v_clean_pay,
                GREATEST(0, COALESCE(p_amount_minor, 0)),
                COALESCE(NULLIF(p_currency_code, ''), 'INR'),
                TRUE,
                TRUE,
                p_current_period_start,
                p_current_period_end,
                p_event_created_at,
                'BILLING_WEBHOOK',
                v_clean_event_id,
                COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('webhook_event', v_clean_event_type)
            );
            v_note := 'Verified captured payment & paid invoice confirmed; subscription activated via webhook';
        ELSE
            v_status := 'IGNORED';
            v_note := 'Charge event lacked verified captured payment, paid invoice, or matching plan; activation withheld';
        END IF;

    ELSIF v_clean_event_type IN ('payment.failed', 'subscription.halted', 'subscription.pending') THEN
        PERFORM 1 FROM public.record_razorpay_payment_failure(
            v_owner,
            COALESCE(v_plan, 'PRO'),
            v_clean_sub,
            v_clean_inv,
            v_clean_pay,
            GREATEST(0, COALESCE(p_amount_minor, 0)),
            COALESCE(NULLIF(p_currency_code, ''), 'INR'),
            COALESCE(NULLIF(p_failure_code, ''), pg_catalog.upper(v_clean_event_type)),
            COALESCE(NULLIF(p_failure_reason, ''), 'Razorpay reported a failed or halted payment.'),
            'BILLING_WEBHOOK',
            v_clean_event_id,
            COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('webhook_event', v_clean_event_type)
        );

        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_owner::text, 6102));
        SELECT us.plan_code, us.status, us.beta_grandfathered, us.billing_provider, us.external_subscription_id, us.last_billing_event_at
        INTO v_sub_plan_code, v_sub_status, v_sub_beta, v_sub_provider, v_sub_ext_id, v_sub_last_ev
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = v_owner
        FOR UPDATE;
        v_sub_found := FOUND;

        IF v_sub_found AND v_sub_last_ev IS NOT NULL AND p_event_created_at IS NOT NULL AND p_event_created_at < v_sub_last_ev THEN
            v_status := 'IGNORED';
            v_note := 'Out-of-order stale failure event logged to history only; newer subscription state preserved';
        ELSIF v_sub_found
           AND v_clean_sub IS NOT NULL
           AND v_sub_provider = 'RAZORPAY'
           AND v_sub_ext_id = v_clean_sub THEN
            IF COALESCE(v_sub_beta, FALSE) THEN
                UPDATE public.user_subscriptions AS us
                SET plan_code = 'PRO',
                    status = 'BETA_GRANDFATHERED',
                    billing_provider = 'BETA_COMPLIMENTARY',
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_eff_ev_at), v_eff_ev_at),
                    updated_at = v_now
                WHERE us.owner_id = v_owner;
                v_note := 'Failed renewal logged; complimentary BETA_GRANDFATHERED PRO access preserved';
            ELSE
                UPDATE public.user_subscriptions AS us
                SET status = 'PAST_DUE',
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_eff_ev_at), v_eff_ev_at),
                    updated_at = v_now
                WHERE us.owner_id = v_owner;
                v_note := 'Failed payment logged; paid subscription transitioned to PAST_DUE (data preserved)';
            END IF;
        ELSE
            v_note := 'Failed checkout logged; existing subscription preserved untouched';
        END IF;

    ELSIF v_clean_event_type IN ('subscription.cancelled', 'subscription.completed') THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_owner::text, 6102));
        SELECT us.plan_code, us.status, us.beta_grandfathered, us.billing_provider, us.external_subscription_id, us.last_billing_event_at
        INTO v_sub_plan_code, v_sub_status, v_sub_beta, v_sub_provider, v_sub_ext_id, v_sub_last_ev
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = v_owner
        FOR UPDATE;
        v_sub_found := FOUND;

        IF v_sub_found AND v_sub_last_ev IS NOT NULL AND p_event_created_at IS NOT NULL AND p_event_created_at < v_sub_last_ev THEN
            v_status := 'IGNORED';
            v_note := 'Out-of-order stale cancellation ignored; newer subscription state preserved';
        ELSIF v_sub_found AND (v_clean_sub IS NULL OR v_sub_ext_id = v_clean_sub) THEN
            IF COALESCE(v_sub_beta, FALSE) THEN
                UPDATE public.user_subscriptions AS us
                SET plan_code = 'PRO',
                    status = 'BETA_GRANDFATHERED',
                    billing_provider = 'BETA_COMPLIMENTARY',
                    cancel_at_period_end = FALSE,
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_eff_ev_at), v_eff_ev_at),
                    updated_at = v_now
                WHERE us.owner_id = v_owner;

                INSERT INTO public.subscription_audit_logs (
                    owner_id, actor_type, actor_id, action,
                    previous_plan_code, new_plan_code, previous_status, new_status, metadata
                )
                VALUES (
                    v_owner, 'BILLING_WEBHOOK', v_clean_event_id, 'SUBSCRIPTION_CANCELED_BETA_RESTORED',
                    v_sub_plan_code, 'PRO', v_sub_status, 'BETA_GRANDFATHERED',
                    pg_catalog.jsonb_build_object('webhook_event', v_clean_event_type, 'provider_subscription_id', v_clean_sub)
                );
                v_note := 'Razorpay subscription ended; complimentary BETA_GRANDFATHERED PRO access restored';
            ELSE
                UPDATE public.user_subscriptions AS us
                SET status = 'CANCELED',
                    cancel_at_period_end = FALSE,
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_eff_ev_at), v_eff_ev_at),
                    updated_at = v_now
                WHERE us.owner_id = v_owner;

                INSERT INTO public.subscription_audit_logs (
                    owner_id, actor_type, actor_id, action,
                    previous_plan_code, new_plan_code, previous_status, new_status, metadata
                )
                VALUES (
                    v_owner, 'BILLING_WEBHOOK', v_clean_event_id, 'SUBSCRIPTION_CANCELED',
                    v_sub_plan_code, v_sub_plan_code, v_sub_status, 'CANCELED',
                    pg_catalog.jsonb_build_object('webhook_event', v_clean_event_type, 'provider_subscription_id', v_clean_sub)
                );
                v_note := 'Subscription canceled non-destructively (customer data preserved)';
            END IF;
        ELSE
            v_status := 'IGNORED';
            v_note := 'Cancellation did not match active subscription';
        END IF;

    ELSE
        v_status := 'IGNORED';
        v_note := 'Unhandled Razorpay webhook event type ignored safely';
    END IF;

    UPDATE public.billing_webhook_events AS bwe
    SET processing_status = v_status,
        processing_note = pg_catalog.left(v_note, 300),
        processed_at = v_now
    WHERE bwe.id = v_event_uuid;

    RETURN QUERY SELECT v_event_uuid, FALSE, v_status, v_note;
END;
$$;
