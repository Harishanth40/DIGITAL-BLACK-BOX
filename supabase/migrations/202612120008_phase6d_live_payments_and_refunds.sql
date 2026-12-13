-- =============================================================================
-- DIGITAL BLACK BOX — PHASE 6D STEP 1 INCREMENTAL MIGRATION:
-- DUAL-MODE LIVE/TEST PAYMENT ARCHITECTURE, EMERGENCY KILL SWITCH,
-- AND RAZORPAY REFUND & DISPUTE LIFECYCLE HANDLING
-- Target: Supabase PostgreSQL 15+ (single-transaction safe incremental upgrade).
--
-- PRESERVATION GUARANTEES:
--   * Previously applied migrations (202612100001 through 202612120007) remain
--     100% unmodified.
--   * Live payments remain DISABLED by default (`allow_live_mode_activation = FALSE`).
--   * Production permanently forbids test-mode payments (`rzp_test_*`, `is_test_mode = TRUE`).
--   * Staging/development permanently forbids live payments (`rzp_live_*`, `is_test_mode = FALSE`).
--   * Emergency kill switch (`emergency_checkout_kill_switch`) blocks ONLY new
--     checkout reservations while keeping cancellation, reconciliation, renewals,
--     failed-renewal webhooks, refunds, and disputes operational.
--   * Zero silent deletion of customer devices, credentials, telemetry, incidents,
--     or immutable financial audit records; complimentary `BETA_GRANDFATHERED` PRO
--     access is preserved across refunds, disputes, cancellations, and downgrades.
--   * PostgreSQL 15+ runtime hardened: empty search_path, #variable_conflict
--     use_column, zero RECORD variables, zero pg_catalog.{greatest,least,
--     coalesce,nullif}(, zero timezone('utc', now()).
--
-- DO NOT EXECUTE AGAINST PRODUCTION SUPABASE WITHOUT EXPLICIT OPERATOR APPROVAL.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. EXTEND `public.billing_runtime_config` (FAIL-CLOSED DUAL-MODE + KILL SWITCH)
-- -----------------------------------------------------------------------------
ALTER TABLE public.billing_runtime_config
    ADD COLUMN IF NOT EXISTS allow_live_mode_activation BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE public.billing_runtime_config
    ADD COLUMN IF NOT EXISTS emergency_checkout_kill_switch BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE public.billing_runtime_config
    DROP CONSTRAINT IF EXISTS chk_brc_no_test_in_prod;

ALTER TABLE public.billing_runtime_config
    ADD CONSTRAINT chk_brc_no_test_in_prod CHECK (
        NOT (environment_name = 'production' AND allow_test_mode_activation = TRUE)
    );

ALTER TABLE public.billing_runtime_config
    DROP CONSTRAINT IF EXISTS chk_brc_no_live_outside_prod;

ALTER TABLE public.billing_runtime_config
    ADD CONSTRAINT chk_brc_no_live_outside_prod CHECK (
        NOT (environment_name <> 'production' AND allow_live_mode_activation = TRUE)
    );

ALTER TABLE public.billing_runtime_config
    DROP CONSTRAINT IF EXISTS chk_brc_mutually_exclusive_modes;

ALTER TABLE public.billing_runtime_config
    ADD CONSTRAINT chk_brc_mutually_exclusive_modes CHECK (
        NOT (allow_test_mode_activation = TRUE AND allow_live_mode_activation = TRUE)
    );

-- -----------------------------------------------------------------------------
-- 2. SEPARATE LIVE RAZORPAY PLAN IDS ON `public.subscription_plans`
-- -----------------------------------------------------------------------------
ALTER TABLE public.subscription_plans
    ADD COLUMN IF NOT EXISTS razorpay_live_plan_id TEXT
    CHECK (razorpay_live_plan_id IS NULL OR pg_catalog.char_length(razorpay_live_plan_id) <= 128);

-- -----------------------------------------------------------------------------
-- 3. EXTEND `public.payment_transactions` FOR DUAL-MODE + REFUND/DISPUTE LEDGER
-- -----------------------------------------------------------------------------
-- Drop Phase 6B `CHECK (is_test_mode = TRUE)` constraint so live production rows
-- may store `is_test_mode = FALSE` while RPCs enforce environment-mode matching.
DO $$
DECLARE
    v_con_name TEXT;
BEGIN
    FOR v_con_name IN
        SELECT c.conname
        FROM pg_catalog.pg_constraint AS c
        JOIN pg_catalog.pg_class AS t ON t.oid = c.conrelid
        JOIN pg_catalog.pg_namespace AS n ON n.oid = t.relnamespace
        WHERE n.nspname = 'public'
          AND t.relname = 'payment_transactions'
          AND c.contype = 'c'
          AND pg_catalog.pg_get_constraintdef(c.oid) LIKE '%is_test_mode%'
    LOOP
        EXECUTE pg_catalog.format('ALTER TABLE public.payment_transactions DROP CONSTRAINT %I', v_con_name);
    END LOOP;
END;
$$;

ALTER TABLE public.payment_transactions
    ALTER COLUMN is_test_mode SET DEFAULT FALSE;

-- Expand `payment_transactions.status` to include PARTIALLY_REFUNDED and DISPUTED
DO $$
DECLARE
    v_con_name TEXT;
BEGIN
    FOR v_con_name IN
        SELECT c.conname
        FROM pg_catalog.pg_constraint AS c
        JOIN pg_catalog.pg_class AS t ON t.oid = c.conrelid
        JOIN pg_catalog.pg_namespace AS n ON n.oid = t.relnamespace
        WHERE n.nspname = 'public'
          AND t.relname = 'payment_transactions'
          AND c.contype = 'c'
          AND pg_catalog.pg_get_constraintdef(c.oid) LIKE '%CAPTURED%'
          AND pg_catalog.pg_get_constraintdef(c.oid) NOT LIKE '%PARTIALLY_REFUNDED%'
    LOOP
        EXECUTE pg_catalog.format('ALTER TABLE public.payment_transactions DROP CONSTRAINT %I', v_con_name);
    END LOOP;
END;
$$;

ALTER TABLE public.payment_transactions
    DROP CONSTRAINT IF EXISTS chk_payment_transactions_status;

ALTER TABLE public.payment_transactions
    ADD CONSTRAINT chk_payment_transactions_status CHECK (
        status IN (
            'PENDING',
            'CREATED',
            'AUTHENTICATED',
            'CAPTURED',
            'PARTIALLY_REFUNDED',
            'REFUNDED',
            'DISPUTED',
            'FAILED',
            'CANCELED'
        )
    );

ALTER TABLE public.payment_transactions
    ADD COLUMN IF NOT EXISTS refunded_amount_minor INTEGER NOT NULL DEFAULT 0;

ALTER TABLE public.payment_transactions
    DROP CONSTRAINT IF EXISTS chk_payment_transactions_refunded_bounds;

ALTER TABLE public.payment_transactions
    ADD CONSTRAINT chk_payment_transactions_refunded_bounds CHECK (
        refunded_amount_minor >= 0
        AND (amount_minor = 0 OR refunded_amount_minor <= amount_minor)
    );

ALTER TABLE public.payment_transactions
    ADD COLUMN IF NOT EXISTS refund_status TEXT NOT NULL DEFAULT 'NONE';

ALTER TABLE public.payment_transactions
    DROP CONSTRAINT IF EXISTS chk_payment_transactions_refund_status;

ALTER TABLE public.payment_transactions
    ADD CONSTRAINT chk_payment_transactions_refund_status CHECK (
        refund_status IN ('NONE', 'PENDING', 'PARTIAL', 'FULL', 'FAILED')
    );

ALTER TABLE public.payment_transactions
    ADD COLUMN IF NOT EXISTS dispute_status TEXT NOT NULL DEFAULT 'NONE';

ALTER TABLE public.payment_transactions
    DROP CONSTRAINT IF EXISTS chk_payment_transactions_dispute_status;

ALTER TABLE public.payment_transactions
    ADD CONSTRAINT chk_payment_transactions_dispute_status CHECK (
        dispute_status IN ('NONE', 'OPEN', 'UNDER_REVIEW', 'ACTION_REQUIRED', 'WON', 'LOST', 'CLOSED')
    );

ALTER TABLE public.payment_transactions
    ADD COLUMN IF NOT EXISTS last_refund_at TIMESTAMPTZ;

ALTER TABLE public.payment_transactions
    ADD COLUMN IF NOT EXISTS last_dispute_at TIMESTAMPTZ;

-- Expand `billing_notifications.category` for refund & dispute alerts
DO $$
DECLARE
    v_con_name TEXT;
BEGIN
    FOR v_con_name IN
        SELECT c.conname
        FROM pg_catalog.pg_constraint AS c
        JOIN pg_catalog.pg_class AS t ON t.oid = c.conrelid
        JOIN pg_catalog.pg_namespace AS n ON n.oid = t.relnamespace
        WHERE n.nspname = 'public'
          AND t.relname = 'billing_notifications'
          AND c.contype = 'c'
          AND pg_catalog.pg_get_constraintdef(c.oid) LIKE '%RENEWAL_SUCCEEDED%'
          AND pg_catalog.pg_get_constraintdef(c.oid) NOT LIKE '%REFUND_FULL%'
    LOOP
        EXECUTE pg_catalog.format('ALTER TABLE public.billing_notifications DROP CONSTRAINT %I', v_con_name);
    END LOOP;
END;
$$;

ALTER TABLE public.billing_notifications
    DROP CONSTRAINT IF EXISTS chk_billing_notifications_category;

ALTER TABLE public.billing_notifications
    ADD CONSTRAINT chk_billing_notifications_category CHECK (
        category IN (
            'ACTIVATED',
            'RENEWAL_SUCCEEDED',
            'RENEWAL_FAILED',
            'HALTED',
            'CANCELLATION_SCHEDULED',
            'CANCELED',
            'DOWNGRADED_TO_FREE',
            'UPGRADED',
            'RECOVERED',
            'REFUND_PENDING',
            'REFUND_PARTIAL',
            'REFUND_FULL',
            'REFUND_FAILED',
            'DISPUTE_OPENED',
            'DISPUTE_ACTION_REQUIRED',
            'DISPUTE_WON',
            'DISPUTE_LOST',
            'DISPUTE_CLOSED'
        )
    );

-- -----------------------------------------------------------------------------
-- 4. NEW TABLE: `public.payment_refunds` (Per-Refund Idempotent Ledger)
--    Unique `provider_refund_id` prevents double-counting cumulative refunds.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.payment_refunds (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    payment_transaction_id UUID NOT NULL REFERENCES public.payment_transactions(id) ON DELETE CASCADE,
    provider TEXT NOT NULL DEFAULT 'RAZORPAY' CHECK (provider = 'RAZORPAY'),
    is_test_mode BOOLEAN NOT NULL DEFAULT FALSE,
    provider_refund_id TEXT NOT NULL UNIQUE CHECK (pg_catalog.char_length(provider_refund_id) BETWEEN 6 AND 128),
    provider_payment_id TEXT NOT NULL CHECK (pg_catalog.char_length(provider_payment_id) BETWEEN 6 AND 128),
    amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
    currency_code TEXT NOT NULL DEFAULT 'INR' CHECK (currency_code = 'INR'),
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'PROCESSED', 'FAILED')),
    speed_requested TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(speed_requested) <= 40),
    speed_processed TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(speed_processed) <= 40),
    acquirer_arn TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(acquirer_arn) <= 128),
    failure_reason TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(failure_reason) <= 300),
    provider_created_at TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
);

CREATE INDEX IF NOT EXISTS idx_payment_refunds_owner_created
    ON public.payment_refunds (owner_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_payment_refunds_tx
    ON public.payment_refunds (payment_transaction_id, status);

DROP TRIGGER IF EXISTS trg_payment_refunds_updated_at ON public.payment_refunds;
CREATE TRIGGER trg_payment_refunds_updated_at
    BEFORE UPDATE ON public.payment_refunds
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();

-- -----------------------------------------------------------------------------
-- 5. NEW TABLE: `public.payment_disputes` (Per-Dispute Chargeback Ledger)
--    Unique `provider_dispute_id` tracks Razorpay dispute lifecycle safely.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.payment_disputes (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    payment_transaction_id UUID NOT NULL REFERENCES public.payment_transactions(id) ON DELETE CASCADE,
    provider TEXT NOT NULL DEFAULT 'RAZORPAY' CHECK (provider = 'RAZORPAY'),
    is_test_mode BOOLEAN NOT NULL DEFAULT FALSE,
    provider_dispute_id TEXT NOT NULL UNIQUE CHECK (pg_catalog.char_length(provider_dispute_id) BETWEEN 6 AND 128),
    provider_payment_id TEXT NOT NULL CHECK (pg_catalog.char_length(provider_payment_id) BETWEEN 6 AND 128),
    amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
    amount_deducted_minor INTEGER NOT NULL DEFAULT 0 CHECK (amount_deducted_minor >= 0),
    currency_code TEXT NOT NULL DEFAULT 'INR' CHECK (currency_code = 'INR'),
    reason_code TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(reason_code) <= 80),
    phase TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(phase) <= 40),
    status TEXT NOT NULL CHECK (
        status IN ('OPEN', 'UNDER_REVIEW', 'ACTION_REQUIRED', 'WON', 'LOST', 'CLOSED')
    ),
    respond_by TIMESTAMPTZ,
    provider_created_at TIMESTAMPTZ,
    resolved_at TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
);

CREATE INDEX IF NOT EXISTS idx_payment_disputes_owner_created
    ON public.payment_disputes (owner_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_payment_disputes_tx
    ON public.payment_disputes (payment_transaction_id, status);

DROP TRIGGER IF EXISTS trg_payment_disputes_updated_at ON public.payment_disputes;
CREATE TRIGGER trg_payment_disputes_updated_at
    BEFORE UPDATE ON public.payment_disputes
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();

-- -----------------------------------------------------------------------------
-- 6. CENTRALIZED DUAL-MODE + EMERGENCY KILL SWITCH GUARD RPC
--    * Production: strictly rejects test mode; requires allow_live_mode_activation=TRUE
--    * Staging/Dev: strictly rejects live mode; requires allow_test_mode_activation=TRUE
--    * Emergency kill switch blocks ONLY 'NEW_CHECKOUT', NEVER 'LIFECYCLE'!
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.assert_billing_runtime_mode(
    p_operation TEXT DEFAULT 'LIFECYCLE',
    p_expected_mode TEXT DEFAULT NULL
)
RETURNS TABLE (
    is_test_mode BOOLEAN,
    environment_name TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_env_name TEXT := NULL;
    v_allow_test BOOLEAN := FALSE;
    v_allow_live BOOLEAN := FALSE;
    v_kill_switch BOOLEAN := FALSE;
    v_op TEXT := pg_catalog.upper(pg_catalog.btrim(COALESCE(p_operation, 'LIFECYCLE')));
    v_exp TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_expected_mode, ''))), '');
BEGIN
    SELECT
        brc.environment_name,
        COALESCE(brc.allow_test_mode_activation, FALSE),
        COALESCE(brc.allow_live_mode_activation, FALSE),
        COALESCE(brc.emergency_checkout_kill_switch, FALSE)
    INTO
        v_env_name,
        v_allow_test,
        v_allow_live,
        v_kill_switch
    FROM public.billing_runtime_config AS brc
    WHERE brc.id = TRUE;

    IF NOT FOUND OR v_env_name IS NULL THEN
        RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    IF v_env_name = 'production' THEN
        IF v_exp = 'test' OR v_allow_test THEN
            RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
        END IF;
        IF NOT v_allow_live THEN
            IF v_exp = 'live' THEN
                RAISE EXCEPTION 'LIVE_PAYMENTS_DISABLED_IN_PRODUCTION' USING ERRCODE = '42501';
            END IF;
            RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
        END IF;
        IF v_op = 'NEW_CHECKOUT' AND v_kill_switch THEN
            RAISE EXCEPTION 'BILLING_CHECKOUT_PAUSED' USING ERRCODE = '42501';
        END IF;
        RETURN QUERY SELECT FALSE, v_env_name;
        RETURN;
    END IF;

    -- Non-production (staging / development)
    IF v_exp = 'live' OR v_allow_live THEN
        RAISE EXCEPTION 'LIVE_PAYMENTS_FORBIDDEN_IN_NON_PRODUCTION' USING ERRCODE = '42501';
    END IF;
    IF NOT v_allow_test THEN
        RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;
    IF v_op = 'NEW_CHECKOUT' AND v_kill_switch THEN
        RAISE EXCEPTION 'BILLING_CHECKOUT_PAUSED' USING ERRCODE = '42501';
    END IF;

    RETURN QUERY SELECT TRUE, v_env_name;
END;
$$;

-- -----------------------------------------------------------------------------
-- 7. DUAL-MODE `reserve_razorpay_checkout_slot` (ENFORCES EMERGENCY KILL SWITCH)
--    Exact 3-argument signature preserved; selects test vs live plan_id cleanly.
-- -----------------------------------------------------------------------------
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
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_plan_price INTEGER := NULL;
    v_plan_rzp_id TEXT := NULL;
    v_sub_found BOOLEAN := FALSE;
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_beta BOOLEAN := FALSE;
    v_sub_prov_status TEXT := 'NONE';
    v_sub_period_end TIMESTAMPTZ := NULL;
    v_sub_provider TEXT := 'NONE';
    v_sub_superseded_status TEXT := 'NONE';
    v_existing_tx_id UUID := NULL;
    v_existing_sub_id TEXT := NULL;
    v_existing_status TEXT := NULL;
    v_existing_created TIMESTAMPTZ := NULL;
    v_new_tx_id UUID := NULL;
    v_tx_kind TEXT := 'INITIAL';
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_plan_id TEXT := pg_catalog.btrim(COALESCE(p_provider_plan_id, ''));
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('NEW_CHECKOUT', NULL) AS rt;

    IF NOT EXISTS (SELECT 1 FROM auth.users AS u WHERE u.id = p_owner_id) THEN
        RAISE EXCEPTION 'OWNER_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    IF p_plan_code NOT IN ('PRO', 'BUSINESS') THEN
        RAISE EXCEPTION 'PAID_PLAN_REQUIRED' USING ERRCODE = '22023';
    END IF;

    IF pg_catalog.char_length(v_clean_plan_id) < 6 OR v_clean_plan_id NOT LIKE 'plan_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_PLAN_ID' USING ERRCODE = '22023';
    END IF;

    SELECT
        sp.price_monthly_minor,
        CASE WHEN v_is_test THEN sp.razorpay_test_plan_id ELSE sp.razorpay_live_plan_id END
    INTO v_plan_price, v_plan_rzp_id
    FROM public.subscription_plans AS sp
    WHERE sp.plan_code = p_plan_code
      AND sp.is_active = TRUE;

    IF NOT FOUND OR v_plan_price IS NULL OR v_plan_price <= 0 THEN
        RAISE EXCEPTION 'INVALID_PLAN_CODE' USING ERRCODE = '22023';
    END IF;

    -- In live mode, explicitly reject any plan_id that matches a test plan_id FIRST!
    IF NOT v_is_test AND EXISTS (
        SELECT 1 FROM public.subscription_plans AS sp
        WHERE sp.razorpay_test_plan_id IS NOT NULL
          AND pg_catalog.btrim(sp.razorpay_test_plan_id) = v_clean_plan_id
    ) THEN
        RAISE EXCEPTION 'TEST_PLAN_FORBIDDEN_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    -- In test mode, explicitly reject any plan_id that matches a live plan_id FIRST!
    IF v_is_test AND EXISTS (
        SELECT 1 FROM public.subscription_plans AS sp
        WHERE sp.razorpay_live_plan_id IS NOT NULL
          AND pg_catalog.btrim(sp.razorpay_live_plan_id) = v_clean_plan_id
    ) THEN
        RAISE EXCEPTION 'LIVE_PLAN_FORBIDDEN_IN_NON_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    IF v_plan_rzp_id IS NOT NULL AND pg_catalog.btrim(v_plan_rzp_id) <> '' AND pg_catalog.btrim(v_plan_rzp_id) <> v_clean_plan_id THEN
        RAISE EXCEPTION 'PROVIDER_PLAN_MISMATCH' USING ERRCODE = '42501';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6201));

    SELECT
        us.plan_code,
        us.status,
        us.beta_grandfathered,
        us.provider_status,
        us.current_period_end,
        us.billing_provider,
        us.superseded_cancel_status
    INTO
        v_sub_plan_code,
        v_sub_status,
        v_sub_beta,
        v_sub_prov_status,
        v_sub_period_end,
        v_sub_provider,
        v_sub_superseded_status
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id
    FOR UPDATE;
    v_sub_found := FOUND;

    IF v_sub_found AND v_sub_superseded_status IN ('PENDING', 'RETRY_PENDING') THEN
        RAISE EXCEPTION 'SUPERSEDED_CANCEL_PENDING' USING ERRCODE = '40001';
    END IF;

    IF v_sub_found AND (COALESCE(v_sub_beta, FALSE) OR v_sub_status = 'BETA_GRANDFATHERED') AND p_plan_code = 'PRO' THEN
        RAISE EXCEPTION 'BETA_ALREADY_HAS_COMPLIMENTARY_PRO' USING ERRCODE = '42501';
    END IF;

    IF v_sub_found
       AND v_sub_plan_code = p_plan_code
       AND v_sub_status = 'ACTIVE'
       AND (
           (v_sub_provider <> 'RAZORPAY' AND (v_sub_period_end IS NULL OR v_sub_period_end > v_now))
           OR (v_sub_provider = 'RAZORPAY' AND v_sub_period_end IS NOT NULL AND v_sub_period_end > v_now)
       ) THEN
        RAISE EXCEPTION 'PLAN_ALREADY_ACTIVE' USING ERRCODE = '42501';
    END IF;

    IF v_sub_found
       AND v_sub_plan_code = p_plan_code
       AND v_sub_status = 'PAST_DUE'
       AND v_sub_prov_status = 'PENDING' THEN
        RAISE EXCEPTION 'RENEWAL_RETRY_IN_PROGRESS' USING ERRCODE = '42501';
    END IF;

    IF v_sub_found
       AND v_sub_plan_code = 'BUSINESS'
       AND p_plan_code = 'PRO'
       AND v_sub_status IN ('ACTIVE', 'PAST_DUE')
       AND (
           (v_sub_provider <> 'RAZORPAY' AND (v_sub_period_end IS NULL OR v_sub_period_end > v_now))
           OR (v_sub_provider = 'RAZORPAY' AND v_sub_period_end IS NOT NULL AND v_sub_period_end > v_now)
       ) THEN
        RAISE EXCEPTION 'DOWNGRADE_USE_CANCELLATION' USING ERRCODE = '42501';
    END IF;

    IF v_sub_found AND v_sub_plan_code = 'PRO' AND p_plan_code = 'BUSINESS' AND v_sub_status IN ('ACTIVE', 'PAST_DUE', 'BETA_GRANDFATHERED') THEN
        v_tx_kind := 'UPGRADE';
    ELSIF v_sub_found AND v_sub_plan_code = p_plan_code AND v_sub_status = 'PAST_DUE' AND v_sub_prov_status = 'HALTED' THEN
        v_tx_kind := 'RETRY_RECOVERY';
    ELSE
        v_tx_kind := 'INITIAL';
    END IF;

    UPDATE public.payment_transactions AS pt
    SET status = 'CANCELED',
        failure_code = 'CHECKOUT_EXPIRED',
        failure_reason = 'Checkout session expired before payment completion.',
        updated_at = v_now
    WHERE pt.owner_id = p_owner_id
      AND (
          (pt.status = 'PENDING' AND pt.created_at < v_now - INTERVAL '2 minutes')
          OR (pt.status = 'CREATED' AND pt.created_at < v_now - INTERVAL '15 minutes')
      );

    IF EXISTS (
        SELECT 1
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.status = 'PENDING'
    ) THEN
        RAISE EXCEPTION 'CHECKOUT_ALREADY_IN_PROGRESS' USING ERRCODE = '40001';
    END IF;

    UPDATE public.payment_transactions AS pt
    SET status = 'CANCELED',
        failure_code = 'CHECKOUT_SUPERSEDED',
        failure_reason = 'Superseded by a newer checkout attempt for another plan.',
        updated_at = v_now
    WHERE pt.owner_id = p_owner_id
      AND pt.plan_code <> p_plan_code
      AND pt.status = 'CREATED';

    SELECT pt.id, pt.provider_subscription_id, pt.status, pt.created_at
    INTO v_existing_tx_id, v_existing_sub_id, v_existing_status, v_existing_created
    FROM public.payment_transactions AS pt
    WHERE pt.owner_id = p_owner_id
      AND pt.plan_code = p_plan_code
      AND pt.status IN ('PENDING', 'CREATED')
      AND pt.is_test_mode = v_is_test
    LIMIT 1
    FOR UPDATE;

    IF FOUND THEN
        IF v_existing_status = 'PENDING' OR v_existing_sub_id IS NULL THEN
            RAISE EXCEPTION 'CHECKOUT_ALREADY_IN_PROGRESS' USING ERRCODE = '40001';
        END IF;
        RETURN QUERY SELECT
            v_existing_tx_id,
            TRUE,
            v_existing_sub_id,
            v_plan_price,
            'INR'::TEXT;
        RETURN;
    END IF;

    INSERT INTO public.payment_transactions (
        owner_id,
        plan_code,
        billing_provider,
        is_test_mode,
        transaction_kind,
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
        v_is_test,
        v_tx_kind,
        v_clean_plan_id,
        v_plan_price,
        'INR',
        'PENDING',
        FALSE,
        FALSE,
        pg_catalog.jsonb_build_object(
            'environment', v_env_name,
            'billing_mode', CASE WHEN v_is_test THEN 'test' ELSE 'live' END,
            'transaction_kind', v_tx_kind,
            'previous_plan_code', v_sub_plan_code,
            'previous_provider', v_sub_provider
        )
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

-- -----------------------------------------------------------------------------
-- 8. DUAL-MODE `finalize_razorpay_checkout_slot` (LIFECYCLE — NOT KILLED MID-FLIGHT)
-- -----------------------------------------------------------------------------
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
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_plan_code TEXT := NULL;
    v_amount INTEGER := 0;
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_sub TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_subscription_id, '')), '');
    v_meta_mode TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_metadata->>'billing_mode', ''))), '');
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', v_meta_mode) AS rt;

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
            'test_mode', v_is_test,
            'environment', v_env_name,
            'transaction_id', p_transaction_id,
            'provider_subscription_id', v_clean_sub,
            'amount_minor', v_amount
        )
    );

    RETURN QUERY SELECT p_transaction_id, 'CREATED'::TEXT, v_clean_sub;
END;
$$;

-- -----------------------------------------------------------------------------
-- 9. DUAL-MODE `apply_razorpay_verified_charge_v2`
--    * Supports live (`is_test_mode=FALSE`, `razorpay_live_plan_id`) and test mode
--    * Protects REFUNDED / PARTIALLY_REFUNDED / DISPUTED rows from late capture overwrite
--    * Prevents late recurring charges on a previously full-refunded/dispute-lost
--      (`superseded_subscription_id`) subscription from re-activating revoked plans!
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.apply_razorpay_verified_charge_v2(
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
    p_next_billing_at TIMESTAMPTZ DEFAULT NULL,
    p_provider_status TEXT DEFAULT 'ACTIVE',
    p_invoice_short_url TEXT DEFAULT NULL,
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
    already_processed BOOLEAN,
    transaction_kind TEXT,
    superseded_subscription_id TEXT,
    renewal_count INTEGER
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_plan_price INTEGER := NULL;
    v_plan_rzp_id TEXT := NULL;
    v_tx_id UUID := NULL;
    v_tx_owner UUID := NULL;
    v_tx_sub TEXT := NULL;
    v_tx_status TEXT := NULL;
    v_tx_kind TEXT := 'INITIAL';
    v_inv_tx_id UUID := NULL;
    v_inv_owner UUID := NULL;
    v_inv_pay TEXT := NULL;
    v_inv_kind TEXT := NULL;
    v_inv_status TEXT := NULL;
    v_prev_found BOOLEAN := FALSE;
    v_prev_plan_code TEXT := NULL;
    v_prev_status TEXT := NULL;
    v_prev_beta BOOLEAN := FALSE;
    v_prev_provider TEXT := NULL;
    v_prev_ext_sub TEXT := NULL;
    v_prev_prov_status TEXT := 'NONE';
    v_prev_period_end TIMESTAMPTZ := NULL;
    v_prev_event_at TIMESTAMPTZ := NULL;
    v_prev_renewal_count INTEGER := 0;
    v_prev_superseded TEXT := NULL;
    v_prev_superseded_status TEXT := 'NONE';
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_period_start TIMESTAMPTZ := COALESCE(p_current_period_start, v_now);
    v_period_end TIMESTAMPTZ := COALESCE(p_current_period_end, COALESCE(p_current_period_start, v_now) + INTERVAL '30 days');
    v_eff_period_end TIMESTAMPTZ := NULL;
    v_next_billing TIMESTAMPTZ := NULL;
    v_eff_event_at TIMESTAMPTZ := COALESCE(p_event_created_at, v_now);
    v_clean_plan_id TEXT := pg_catalog.btrim(COALESCE(p_provider_plan_id, ''));
    v_clean_sub TEXT := pg_catalog.btrim(COALESCE(p_provider_subscription_id, ''));
    v_clean_inv TEXT := pg_catalog.btrim(COALESCE(p_provider_invoice_id, ''));
    v_clean_pay TEXT := pg_catalog.btrim(COALESCE(p_provider_payment_id, ''));
    v_clean_prov_status TEXT := CASE
        WHEN pg_catalog.upper(pg_catalog.btrim(COALESCE(p_provider_status, 'ACTIVE'))) IN ('ACTIVE', 'COMPLETED')
            THEN pg_catalog.upper(pg_catalog.btrim(COALESCE(p_provider_status, 'ACTIVE')))
        ELSE 'ACTIVE'
    END;
    v_safe_inv_url TEXT := public.sanitize_razorpay_hosted_url(p_invoice_short_url);
    v_audit_action TEXT := 'PAYMENT_VERIFIED_SUBSCRIPTION_ACTIVATED';
    v_notif_cat TEXT := 'ACTIVATED';
    v_notif_title TEXT := '';
    v_notif_msg TEXT := '';
    v_superseded_sub TEXT := NULL;
    v_superseded_status TEXT := 'NONE';
    v_new_renewal_count INTEGER := 0;
    v_meta_mode TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_metadata->>'billing_mode', ''))), '');
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', v_meta_mode) AS rt;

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

    SELECT
        sp.price_monthly_minor,
        CASE WHEN v_is_test THEN sp.razorpay_test_plan_id ELSE sp.razorpay_live_plan_id END
    INTO v_plan_price, v_plan_rzp_id
    FROM public.subscription_plans AS sp
    WHERE sp.plan_code = p_plan_code
      AND sp.is_active = TRUE;

    IF NOT FOUND OR v_plan_price IS NULL OR v_plan_price <= 0 THEN
        RAISE EXCEPTION 'INVALID_PLAN_CODE' USING ERRCODE = '22023';
    END IF;

    IF p_amount_minor IS NULL OR p_amount_minor <> v_plan_price THEN
        RAISE EXCEPTION 'EXACT_AMOUNT_MISMATCH' USING ERRCODE = '22023';
    END IF;

    IF NOT v_is_test AND EXISTS (
        SELECT 1 FROM public.subscription_plans AS sp
        WHERE sp.razorpay_test_plan_id IS NOT NULL
          AND pg_catalog.btrim(sp.razorpay_test_plan_id) = v_clean_plan_id
    ) THEN
        RAISE EXCEPTION 'TEST_PLAN_FORBIDDEN_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    IF v_is_test AND EXISTS (
        SELECT 1 FROM public.subscription_plans AS sp
        WHERE sp.razorpay_live_plan_id IS NOT NULL
          AND pg_catalog.btrim(sp.razorpay_live_plan_id) = v_clean_plan_id
    ) THEN
        RAISE EXCEPTION 'LIVE_PLAN_FORBIDDEN_IN_NON_PRODUCTION' USING ERRCODE = '42501';
    END IF;

    IF v_plan_rzp_id IS NOT NULL AND pg_catalog.btrim(v_plan_rzp_id) <> '' AND pg_catalog.btrim(v_plan_rzp_id) <> v_clean_plan_id THEN
        RAISE EXCEPTION 'PROVIDER_PLAN_MISMATCH' USING ERRCODE = '42501';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    SELECT
        us.plan_code,
        us.status,
        us.beta_grandfathered,
        us.billing_provider,
        us.external_subscription_id,
        us.provider_status,
        us.current_period_end,
        us.last_billing_event_at,
        us.renewal_count,
        us.superseded_subscription_id,
        us.superseded_cancel_status
    INTO
        v_prev_plan_code,
        v_prev_status,
        v_prev_beta,
        v_prev_provider,
        v_prev_ext_sub,
        v_prev_prov_status,
        v_prev_period_end,
        v_prev_event_at,
        v_prev_renewal_count,
        v_prev_superseded,
        v_prev_superseded_status
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id
    FOR UPDATE;
    v_prev_found := FOUND;

    -- 2. Strict payment replay / idempotency check (protects CAPTURED, PARTIALLY_REFUNDED, REFUNDED, DISPUTED!)
    SELECT pt.id, pt.owner_id, pt.provider_subscription_id, pt.status, pt.transaction_kind
    INTO v_tx_id, v_tx_owner, v_tx_sub, v_tx_status, v_tx_kind
    FROM public.payment_transactions AS pt
    WHERE pt.provider_payment_id = v_clean_pay
    FOR UPDATE;

    IF FOUND THEN
        IF v_tx_owner <> p_owner_id OR COALESCE(v_tx_sub, '') <> v_clean_sub THEN
            RAISE EXCEPTION 'PAYMENT_REPLAY_DETECTED' USING ERRCODE = '42501';
        END IF;
        IF v_tx_status IN ('CAPTURED', 'PARTIALLY_REFUNDED', 'REFUNDED', 'DISPUTED') THEN
            RETURN QUERY SELECT
                v_tx_id,
                p_owner_id,
                COALESCE(v_prev_plan_code, p_plan_code),
                COALESCE(v_prev_status, 'ACTIVE'),
                v_tx_status,
                TRUE,
                COALESCE(v_tx_kind, 'INITIAL'),
                CASE WHEN v_prev_superseded_status IN ('PENDING', 'RETRY_PENDING') THEN v_prev_superseded ELSE NULL END,
                COALESCE(v_prev_renewal_count, 0);
            RETURN;
        END IF;
    END IF;

    -- 3. Strict settled-invoice replay / idempotency check
    SELECT pt.id, pt.owner_id, pt.provider_payment_id, pt.transaction_kind, pt.status
    INTO v_inv_tx_id, v_inv_owner, v_inv_pay, v_inv_kind, v_inv_status
    FROM public.payment_transactions AS pt
    WHERE pt.provider_invoice_id = v_clean_inv
      AND pt.status IN ('CAPTURED', 'PARTIALLY_REFUNDED', 'REFUNDED', 'DISPUTED')
    FOR UPDATE;

    IF FOUND THEN
        IF v_inv_owner <> p_owner_id OR COALESCE(v_inv_pay, '') <> v_clean_pay THEN
            RAISE EXCEPTION 'INVOICE_REPLAY_DETECTED' USING ERRCODE = '42501';
        END IF;
        RETURN QUERY SELECT
            v_inv_tx_id,
            p_owner_id,
            COALESCE(v_prev_plan_code, p_plan_code),
            COALESCE(v_prev_status, 'ACTIVE'),
            v_inv_status,
            TRUE,
            COALESCE(v_inv_kind, 'INITIAL'),
            CASE WHEN v_prev_superseded_status IN ('PENDING', 'RETRY_PENDING') THEN v_prev_superseded ELSE NULL END,
            COALESCE(v_prev_renewal_count, 0);
        RETURN;
    END IF;

    -- 4. Determine lifecycle transaction kind
    IF v_prev_found AND v_prev_ext_sub IS NOT NULL AND v_prev_ext_sub = v_clean_sub THEN
        IF v_prev_status = 'PAST_DUE' THEN
            v_tx_kind := 'RETRY_RECOVERY';
            v_audit_action := 'RENEWAL_RECOVERED';
            v_notif_cat := 'RECOVERED';
            v_notif_title := p_plan_code || ' RENEWAL RECOVERED';
            v_notif_msg := 'Your recurring payment succeeded and your ' || p_plan_code || ' subscription is active again.';
        ELSE
            v_tx_kind := 'RENEWAL';
            v_audit_action := 'SUBSCRIPTION_RENEWED';
            v_notif_cat := 'RENEWAL_SUCCEEDED';
            v_notif_title := p_plan_code || ' SUBSCRIPTION RENEWED';
            v_notif_msg := 'Automatic monthly renewal succeeded for your ' || p_plan_code || ' plan.';
        END IF;
        v_new_renewal_count := COALESCE(v_prev_renewal_count, 0) + 1;
        v_eff_period_end := CASE
            WHEN v_prev_period_end IS NOT NULL THEN GREATEST(v_prev_period_end, v_period_end)
            ELSE v_period_end
        END;
    ELSIF v_prev_found
          AND v_prev_plan_code = 'PRO'
          AND p_plan_code = 'BUSINESS'
          AND v_prev_status IN ('ACTIVE', 'PAST_DUE', 'BETA_GRANDFATHERED') THEN
        v_tx_kind := 'UPGRADE';
        v_audit_action := 'SUBSCRIPTION_UPGRADED';
        v_notif_cat := 'UPGRADED';
        v_notif_title := 'UPGRADED TO BUSINESS PLAN';
        v_notif_msg := 'Your verified upgrade to BUSINESS (20 devices, 30-day retention, fleet analytics) is active immediately.';
        v_new_renewal_count := 0;
        v_eff_period_end := v_period_end;
        IF v_prev_provider = 'RAZORPAY'
           AND v_prev_ext_sub IS NOT NULL
           AND v_prev_ext_sub <> v_clean_sub
           AND v_prev_prov_status NOT IN ('CANCELLED', 'COMPLETED', 'EXPIRED') THEN
            v_superseded_sub := v_prev_ext_sub;
            v_superseded_status := 'PENDING';
        END IF;
    ELSE
        v_tx_kind := 'INITIAL';
        v_audit_action := CASE WHEN v_prev_found THEN 'PAYMENT_VERIFIED_SUBSCRIPTION_ACTIVATED' ELSE 'SUBSCRIPTION_CREATED' END;
        v_notif_cat := 'ACTIVATED';
        v_notif_title := p_plan_code || ' PLAN ACTIVATED';
        v_notif_msg := 'Verified payment confirmed. Your ' || p_plan_code || ' subscription is now active.';
        v_new_renewal_count := 0;
        v_eff_period_end := v_period_end;
        IF v_prev_found
           AND v_prev_provider = 'RAZORPAY'
           AND v_prev_ext_sub IS NOT NULL
           AND v_prev_ext_sub <> v_clean_sub
           AND v_prev_prov_status IN ('ACTIVE', 'PENDING', 'HALTED') THEN
            v_superseded_sub := v_prev_ext_sub;
            v_superseded_status := 'PENDING';
        END IF;
    END IF;

    -- 5. Bind to existing CREATED checkout row or insert captured row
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
        SET is_test_mode = v_is_test,
            transaction_kind = v_tx_kind,
            provider_plan_id = v_clean_plan_id,
            provider_invoice_id = v_clean_inv,
            provider_payment_id = v_clean_pay,
            billing_period_start = v_period_start,
            billing_period_end = v_eff_period_end,
            invoice_short_url = COALESCE(v_safe_inv_url, pt.invoice_short_url),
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
            transaction_kind,
            provider_plan_id,
            provider_subscription_id,
            provider_invoice_id,
            provider_payment_id,
            billing_period_start,
            billing_period_end,
            invoice_short_url,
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
            v_is_test,
            v_tx_kind,
            v_clean_plan_id,
            v_clean_sub,
            v_clean_inv,
            v_clean_pay,
            v_period_start,
            v_eff_period_end,
            v_safe_inv_url,
            v_plan_price,
            'INR',
            'CAPTURED',
            TRUE,
            TRUE,
            COALESCE(p_metadata, '{}'::jsonb)
        )
        RETURNING id INTO v_tx_id;
    END IF;

    -- 6. Guard against late/recurring charges on a superseded, full-refunded, or dispute-lost
    --    subscription (`v_prev_ext_sub` may be NULL after full refund or lost dispute!):
    --    NEVER re-activate a revoked/replaced subscription; flag for immediate cancellation retry!
    IF v_prev_found
       AND v_prev_superseded IS NOT NULL
       AND v_clean_sub = v_prev_superseded
       AND COALESCE(v_prev_ext_sub, '') <> v_clean_sub THEN
        UPDATE public.user_subscriptions AS us
        SET superseded_cancel_status = CASE
                WHEN us.superseded_cancel_status = 'CANCELED' THEN 'CANCELED'
                ELSE 'RETRY_PENDING'
            END,
            updated_at = v_now
        WHERE us.owner_id = p_owner_id;

        INSERT INTO public.subscription_audit_logs (
            owner_id, actor_type, actor_id, action,
            previous_plan_code, new_plan_code, previous_status, new_status, metadata
        )
        VALUES (
            p_owner_id,
            p_actor_type,
            pg_catalog.left(COALESCE(p_actor_id, 'razorpay-webhook'), 128),
            'SUPERSEDED_SUBSCRIPTION_LATE_CHARGE',
            v_prev_plan_code,
            v_prev_plan_code,
            v_prev_status,
            v_prev_status,
            pg_catalog.jsonb_build_object(
                'superseded_subscription_id', v_clean_sub,
                'active_subscription_id', v_prev_ext_sub,
                'provider_payment_id', v_clean_pay,
                'provider_invoice_id', v_clean_inv,
                'test_mode', v_is_test
            )
        );

        PERFORM public.emit_billing_notification(
            p_owner_id,
            'superseded_late:' || v_clean_pay,
            'UPGRADED',
            'WARNING',
            'LATE CHARGE ON REPLACED OR REFUNDED SUBSCRIPTION DETECTED',
            'Your ' || COALESCE(v_prev_plan_code, 'current') || ' plan state was preserved. We queued immediate cancellation cleanup for the prior subscription so it will not auto-bill again.',
            '/cloud/billing'
        );

        RETURN QUERY SELECT
            v_tx_id,
            p_owner_id,
            v_prev_plan_code,
            v_prev_status,
            'CAPTURED'::TEXT,
            FALSE,
            v_tx_kind,
            v_prev_superseded,
            COALESCE(v_prev_renewal_count, 0);
        RETURN;
    END IF;

    -- 6B. Guard against concurrent overlapping subscriptions
    IF v_prev_found
       AND v_prev_provider = 'RAZORPAY'
       AND v_prev_ext_sub IS NOT NULL
       AND v_prev_ext_sub <> v_clean_sub
       AND v_prev_status IN ('ACTIVE', 'PAST_DUE')
       AND v_prev_period_end IS NOT NULL
       AND v_prev_period_end > v_now
       AND (
           (v_prev_plan_code = 'BUSINESS' AND p_plan_code = 'PRO')
           OR (v_prev_plan_code = p_plan_code AND v_prev_status = 'ACTIVE')
       ) THEN
        UPDATE public.user_subscriptions AS us
        SET superseded_subscription_id = v_clean_sub,
            superseded_cancel_status = 'PENDING',
            updated_at = v_now
        WHERE us.owner_id = p_owner_id;

        INSERT INTO public.subscription_audit_logs (
            owner_id, actor_type, actor_id, action,
            previous_plan_code, new_plan_code, previous_status, new_status, metadata
        )
        VALUES (
            p_owner_id,
            p_actor_type,
            pg_catalog.left(COALESCE(p_actor_id, 'billing-checkout'), 128),
            CASE
                WHEN v_prev_plan_code = 'BUSINESS' AND p_plan_code = 'PRO'
                    THEN 'OVERLAPPING_SUBSCRIPTION_AUTO_CANCELED'
                ELSE 'DUPLICATE_SUBSCRIPTION_AUTO_CANCELED'
            END,
            v_prev_plan_code,
            v_prev_plan_code,
            v_prev_status,
            v_prev_status,
            pg_catalog.jsonb_build_object(
                'kept_active_subscription_id', v_prev_ext_sub,
                'canceled_overlapping_subscription_id', v_clean_sub,
                'provider_payment_id', v_clean_pay,
                'provider_invoice_id', v_clean_inv,
                'test_mode', v_is_test
            )
        );

        PERFORM public.emit_billing_notification(
            p_owner_id,
            'overlap_cancel:' || v_clean_pay,
            'UPGRADED',
            'WARNING',
            'DUPLICATE SUBSCRIPTION PREVENTED',
            'Your active ' || v_prev_plan_code || ' plan was preserved and an overlapping recurring subscription was queued for immediate cancellation to prevent double billing.',
            '/cloud/billing'
        );

        RETURN QUERY SELECT
            v_tx_id,
            p_owner_id,
            v_prev_plan_code,
            v_prev_status,
            'CAPTURED'::TEXT,
            FALSE,
            v_tx_kind,
            v_clean_sub,
            COALESCE(v_prev_renewal_count, 0);
        RETURN;
    END IF;

    -- 7. Guard out-of-order stale events
    IF v_prev_found AND (
        (v_prev_event_at IS NOT NULL AND p_event_created_at IS NOT NULL AND p_event_created_at < v_prev_event_at)
        OR (
            v_prev_ext_sub IS NOT NULL
            AND v_prev_ext_sub = v_clean_sub
            AND v_prev_period_end IS NOT NULL
            AND p_current_period_end IS NOT NULL
            AND p_current_period_end < v_prev_period_end
        )
    ) THEN
        RETURN QUERY SELECT
            v_tx_id,
            p_owner_id,
            v_prev_plan_code,
            v_prev_status,
            'CAPTURED'::TEXT,
            FALSE,
            v_tx_kind,
            NULL::TEXT,
            COALESCE(v_prev_renewal_count, 0);
        RETURN;
    END IF;

    v_next_billing := CASE
        WHEN v_clean_prov_status = 'COMPLETED' THEN NULL
        ELSE COALESCE(p_next_billing_at, v_eff_period_end)
    END;

    INSERT INTO public.user_subscriptions (
        owner_id,
        plan_code,
        status,
        beta_grandfathered,
        is_test_subscription,
        billing_provider,
        external_subscription_id,
        provider_status,
        current_period_start,
        current_period_end,
        next_billing_at,
        canceled_at,
        renewal_count,
        payment_retry_url,
        last_failure_code,
        last_failure_reason,
        superseded_subscription_id,
        superseded_cancel_status,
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
        v_is_test,
        'RAZORPAY',
        v_clean_sub,
        v_clean_prov_status,
        v_period_start,
        v_eff_period_end,
        v_next_billing,
        NULL,
        v_new_renewal_count,
        NULL,
        '',
        '',
        v_superseded_sub,
        v_superseded_status,
        v_eff_event_at,
        FALSE,
        NULL,
        v_now
    )
    ON CONFLICT (owner_id) DO UPDATE SET
        plan_code = EXCLUDED.plan_code,
        status = 'ACTIVE',
        beta_grandfathered = public.user_subscriptions.beta_grandfathered,
        is_test_subscription = EXCLUDED.is_test_subscription,
        billing_provider = 'RAZORPAY',
        external_subscription_id = EXCLUDED.external_subscription_id,
        provider_status = EXCLUDED.provider_status,
        current_period_start = EXCLUDED.current_period_start,
        current_period_end = EXCLUDED.current_period_end,
        next_billing_at = EXCLUDED.next_billing_at,
        canceled_at = NULL,
        renewal_count = EXCLUDED.renewal_count,
        payment_retry_url = NULL,
        last_failure_code = '',
        last_failure_reason = '',
        superseded_subscription_id = COALESCE(EXCLUDED.superseded_subscription_id, public.user_subscriptions.superseded_subscription_id),
        superseded_cancel_status = CASE
            WHEN EXCLUDED.superseded_subscription_id IS NOT NULL THEN EXCLUDED.superseded_cancel_status
            ELSE public.user_subscriptions.superseded_cancel_status
        END,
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
        v_audit_action,
        v_prev_plan_code,
        p_plan_code,
        v_prev_status,
        'ACTIVE',
        pg_catalog.jsonb_build_object(
            'provider', 'RAZORPAY',
            'test_mode', v_is_test,
            'environment', v_env_name,
            'transaction_kind', v_tx_kind,
            'transaction_id', v_tx_id,
            'provider_plan_id', v_clean_plan_id,
            'provider_subscription_id', v_clean_sub,
            'provider_invoice_id', v_clean_inv,
            'provider_payment_id', v_clean_pay,
            'amount_minor', v_plan_price,
            'renewal_count', v_new_renewal_count,
            'superseded_subscription_id', v_superseded_sub
        )
    );

    PERFORM public.emit_billing_notification(
        p_owner_id,
        'charge:' || v_clean_pay,
        v_notif_cat,
        'INFO',
        v_notif_title,
        v_notif_msg,
        COALESCE(v_safe_inv_url, '/cloud/billing')
    );

    RETURN QUERY SELECT
        v_tx_id,
        p_owner_id,
        p_plan_code,
        'ACTIVE'::TEXT,
        'CAPTURED'::TEXT,
        FALSE,
        v_tx_kind,
        v_superseded_sub,
        v_new_renewal_count;
END;
$$;

-- -----------------------------------------------------------------------------
-- 10. DUAL-MODE `schedule_razorpay_subscription_cancellation` (LIFECYCLE)
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.schedule_razorpay_subscription_cancellation(
    p_owner_id UUID,
    p_provider_subscription_id TEXT,
    p_provider_status TEXT DEFAULT 'ACTIVE',
    p_current_period_end TIMESTAMPTZ DEFAULT NULL,
    p_actor_id TEXT DEFAULT 'billing-lifecycle',
    p_metadata JSONB DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    owner_id UUID,
    plan_code TEXT,
    status TEXT,
    provider_status TEXT,
    cancel_at_period_end BOOLEAN,
    current_period_end TIMESTAMPTZ,
    downgrade_target_plan_code TEXT,
    already_scheduled BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_sub_plan TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_beta BOOLEAN := FALSE;
    v_sub_provider TEXT := NULL;
    v_sub_ext_id TEXT := NULL;
    v_sub_prov_status TEXT := 'NONE';
    v_sub_end TIMESTAMPTZ := NULL;
    v_sub_cancel_end BOOLEAN := FALSE;
    v_eff_end TIMESTAMPTZ := NULL;
    v_clean_sub TEXT := pg_catalog.btrim(COALESCE(p_provider_subscription_id, ''));
    v_clean_prov TEXT := pg_catalog.upper(pg_catalog.btrim(COALESCE(p_provider_status, 'ACTIVE')));
    v_target_plan TEXT := 'FREE';
    v_new_status TEXT := 'ACTIVE';
    v_meta_mode TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_metadata->>'billing_mode', ''))), '');
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', v_meta_mode) AS rt;

    IF v_clean_prov NOT IN ('NONE', 'CREATED', 'AUTHENTICATED', 'ACTIVE', 'PENDING', 'HALTED', 'CANCELLED', 'COMPLETED', 'EXPIRED', 'PAUSED') THEN
        v_clean_prov := 'ACTIVE';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    SELECT
        us.plan_code,
        us.status,
        us.beta_grandfathered,
        us.billing_provider,
        us.external_subscription_id,
        us.provider_status,
        us.current_period_end,
        us.cancel_at_period_end
    INTO
        v_sub_plan,
        v_sub_status,
        v_sub_beta,
        v_sub_provider,
        v_sub_ext_id,
        v_sub_prov_status,
        v_sub_end,
        v_sub_cancel_end
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id
    FOR UPDATE;

    IF NOT FOUND OR v_sub_provider <> 'RAZORPAY' OR COALESCE(v_sub_ext_id, '') <> v_clean_sub THEN
        RAISE EXCEPTION 'NO_ACTIVE_PAID_SUBSCRIPTION' USING ERRCODE = 'P0002';
    END IF;

    v_target_plan := CASE WHEN COALESCE(v_sub_beta, FALSE) THEN 'PRO' ELSE 'FREE' END;
    v_eff_end := COALESCE(p_current_period_end, v_sub_end);

    IF COALESCE(v_sub_cancel_end, FALSE) THEN
        RETURN QUERY SELECT
            p_owner_id,
            v_sub_plan,
            v_sub_status,
            v_sub_prov_status,
            TRUE,
            v_eff_end,
            v_target_plan,
            TRUE;
        RETURN;
    END IF;

    v_new_status := CASE
        WHEN v_clean_prov = 'CANCELLED' THEN 'CANCELED'
        ELSE v_sub_status
    END;

    UPDATE public.user_subscriptions AS us
    SET status = v_new_status,
        provider_status = v_clean_prov,
        current_period_end = COALESCE(v_eff_end, us.current_period_end),
        cancel_at_period_end = TRUE,
        canceled_at = COALESCE(us.canceled_at, v_now),
        next_billing_at = NULL,
        payment_retry_url = NULL,
        downgrade_target_plan_code = v_target_plan,
        last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_now), v_now),
        updated_at = v_now
    WHERE us.owner_id = p_owner_id;

    INSERT INTO public.subscription_audit_logs (
        owner_id, actor_type, actor_id, action,
        previous_plan_code, new_plan_code, previous_status, new_status, metadata
    )
    VALUES (
        p_owner_id,
        'SYSTEM',
        pg_catalog.left(COALESCE(p_actor_id, 'billing-lifecycle'), 128),
        'SUBSCRIPTION_CANCEL_SCHEDULED',
        v_sub_plan,
        v_sub_plan,
        v_sub_status,
        v_new_status,
        COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object(
            'provider_subscription_id', v_clean_sub,
            'access_until', v_eff_end,
            'downgrade_target_plan_code', v_target_plan,
            'test_mode', v_is_test
        )
    );

    PERFORM public.emit_billing_notification(
        p_owner_id,
        'cancel_sched:' || v_clean_sub,
        'CANCELLATION_SCHEDULED',
        'WARNING',
        'SUBSCRIPTION CANCELLATION SCHEDULED',
        'Auto-renewal is turned off for your ' || v_sub_plan || ' plan. Full paid features remain active until the end of your current paid billing period, with zero data deletion.',
        '/cloud/billing'
    );

    IF v_eff_end IS NULL OR v_eff_end <= v_now THEN
        PERFORM 1 FROM public.expire_overdue_subscriptions(p_owner_id);
        SELECT us.plan_code, us.status, us.provider_status, us.cancel_at_period_end, us.current_period_end, us.downgrade_target_plan_code
        INTO v_sub_plan, v_new_status, v_clean_prov, v_sub_cancel_end, v_eff_end, v_target_plan
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = p_owner_id;
        RETURN QUERY SELECT
            p_owner_id, v_sub_plan, v_new_status, v_clean_prov, v_sub_cancel_end, v_eff_end, v_target_plan, FALSE;
        RETURN;
    END IF;

    RETURN QUERY SELECT
        p_owner_id,
        v_sub_plan,
        v_new_status,
        v_clean_prov,
        TRUE,
        v_eff_end,
        v_target_plan,
        FALSE;
END;
$$;

-- -----------------------------------------------------------------------------
-- 11. DUAL-MODE `mark_superseded_subscription_canceled` (LIFECYCLE)
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.mark_superseded_subscription_canceled(
    p_owner_id UUID,
    p_superseded_subscription_id TEXT,
    p_canceled BOOLEAN DEFAULT TRUE,
    p_note TEXT DEFAULT ''
)
RETURNS TABLE (
    owner_id UUID,
    superseded_subscription_id TEXT,
    superseded_cancel_status TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_cur_sup TEXT := NULL;
    v_cur_st TEXT := 'NONE';
    v_cur_plan TEXT := NULL;
    v_cur_status TEXT := NULL;
    v_clean_sub TEXT := pg_catalog.btrim(COALESCE(p_superseded_subscription_id, ''));
    v_next_st TEXT := CASE WHEN COALESCE(p_canceled, FALSE) THEN 'CANCELED' ELSE 'RETRY_PENDING' END;
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', NULL) AS rt;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    SELECT us.superseded_subscription_id, us.superseded_cancel_status, us.plan_code, us.status
    INTO v_cur_sup, v_cur_st, v_cur_plan, v_cur_status
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id
    FOR UPDATE;

    IF NOT FOUND OR COALESCE(v_cur_sup, '') <> v_clean_sub THEN
        RETURN QUERY SELECT p_owner_id, v_clean_sub, COALESCE(v_cur_st, 'NONE');
        RETURN;
    END IF;

    IF v_cur_st = 'CANCELED' THEN
        RETURN QUERY SELECT p_owner_id, v_clean_sub, 'CANCELED'::TEXT;
        RETURN;
    END IF;

    UPDATE public.user_subscriptions AS us
    SET superseded_cancel_status = v_next_st,
        updated_at = v_now
    WHERE us.owner_id = p_owner_id;

    IF v_next_st = 'CANCELED' THEN
        INSERT INTO public.subscription_audit_logs (
            owner_id, actor_type, actor_id, action,
            previous_plan_code, new_plan_code, previous_status, new_status, metadata
        )
        VALUES (
            p_owner_id,
            'SYSTEM',
            'superseded-cancel',
            'SUPERSEDED_SUBSCRIPTION_CANCELED',
            v_cur_plan,
            v_cur_plan,
            v_cur_status,
            v_cur_status,
            pg_catalog.jsonb_build_object(
                'superseded_subscription_id', v_clean_sub,
                'test_mode', v_is_test,
                'note', pg_catalog.left(COALESCE(p_note, ''), 240)
            )
        );
    ELSIF v_next_st = 'RETRY_PENDING' AND v_cur_st <> 'RETRY_PENDING' THEN
        INSERT INTO public.subscription_audit_logs (
            owner_id, actor_type, actor_id, action,
            previous_plan_code, new_plan_code, previous_status, new_status, metadata
        )
        VALUES (
            p_owner_id,
            'SYSTEM',
            'superseded-cancel',
            'SUPERSEDED_SUBSCRIPTION_CANCEL_RETRY_PENDING',
            v_cur_plan,
            v_cur_plan,
            v_cur_status,
            v_cur_status,
            pg_catalog.jsonb_build_object(
                'superseded_subscription_id', v_clean_sub,
                'test_mode', v_is_test,
                'note', pg_catalog.left(COALESCE(p_note, 'Transient Razorpay error; queued for automatic retry'), 240)
            )
        );
    END IF;

    RETURN QUERY SELECT p_owner_id, v_clean_sub, v_next_st;
END;
$$;

-- -----------------------------------------------------------------------------
-- 12. DUAL-MODE `sync_razorpay_subscription_snapshot` (LIFECYCLE)
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.sync_razorpay_subscription_snapshot(
    p_owner_id UUID,
    p_provider_subscription_id TEXT,
    p_provider_status TEXT,
    p_current_period_start TIMESTAMPTZ DEFAULT NULL,
    p_current_period_end TIMESTAMPTZ DEFAULT NULL,
    p_next_billing_at TIMESTAMPTZ DEFAULT NULL,
    p_payment_retry_url TEXT DEFAULT NULL,
    p_has_scheduled_cancel BOOLEAN DEFAULT FALSE
)
RETURNS TABLE (
    owner_id UUID,
    plan_code TEXT,
    status TEXT,
    provider_status TEXT,
    current_period_end TIMESTAMPTZ,
    next_billing_at TIMESTAMPTZ,
    reconciled_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_sub TEXT := pg_catalog.btrim(COALESCE(p_provider_subscription_id, ''));
    v_clean_prov TEXT := pg_catalog.upper(pg_catalog.btrim(COALESCE(p_provider_status, 'ACTIVE')));
    v_safe_retry_url TEXT := public.sanitize_razorpay_hosted_url(p_payment_retry_url);
    v_sub_plan TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_ext TEXT := NULL;
    v_sub_end TIMESTAMPTZ := NULL;
    v_sub_cancel BOOLEAN := FALSE;
    v_new_status TEXT := NULL;
    v_new_end TIMESTAMPTZ := NULL;
    v_new_next TIMESTAMPTZ := NULL;
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', NULL) AS rt;

    IF v_clean_prov NOT IN ('NONE', 'CREATED', 'AUTHENTICATED', 'ACTIVE', 'PENDING', 'HALTED', 'CANCELLED', 'COMPLETED', 'EXPIRED', 'PAUSED') THEN
        v_clean_prov := 'ACTIVE';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    SELECT us.plan_code, us.status, us.external_subscription_id, us.current_period_end, us.cancel_at_period_end
    INTO v_sub_plan, v_sub_status, v_sub_ext, v_sub_end, v_sub_cancel
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id
    FOR UPDATE;

    IF NOT FOUND OR COALESCE(v_sub_ext, '') <> v_clean_sub THEN
        RETURN QUERY
        SELECT us.owner_id, us.plan_code, us.status, us.provider_status, us.current_period_end, us.next_billing_at, v_now
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = p_owner_id;
        RETURN;
    END IF;

    v_new_end := v_sub_end;

    IF v_clean_prov IN ('PENDING', 'HALTED') THEN
        v_new_status := 'PAST_DUE';
        v_new_next := CASE WHEN v_clean_prov = 'PENDING' THEN p_next_billing_at ELSE NULL END;
    ELSIF v_clean_prov IN ('CANCELLED', 'COMPLETED', 'EXPIRED') THEN
        v_new_status := 'CANCELED';
        v_new_next := NULL;
        v_sub_cancel := TRUE;
    ELSE
        v_new_status := v_sub_status;
        v_sub_cancel := v_sub_cancel OR COALESCE(p_has_scheduled_cancel, FALSE);
        v_new_next := CASE WHEN v_sub_cancel THEN NULL ELSE COALESCE(p_next_billing_at, v_new_end) END;
    END IF;

    UPDATE public.user_subscriptions AS us
    SET status = v_new_status,
        provider_status = v_clean_prov,
        current_period_start = COALESCE(us.current_period_start, p_current_period_start),
        current_period_end = v_new_end,
        next_billing_at = v_new_next,
        cancel_at_period_end = v_sub_cancel,
        payment_retry_url = CASE
            WHEN v_clean_prov IN ('PENDING', 'HALTED') THEN COALESCE(v_safe_retry_url, us.payment_retry_url)
            ELSE NULL
        END,
        last_reconciled_at = v_now,
        updated_at = v_now
    WHERE us.owner_id = p_owner_id;

    PERFORM 1 FROM public.expire_overdue_subscriptions(p_owner_id);

    RETURN QUERY
    SELECT us.owner_id, us.plan_code, us.status, us.provider_status, us.current_period_end, us.next_billing_at, v_now
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id;
END;
$$;

-- -----------------------------------------------------------------------------
-- 13. DUAL-MODE `record_razorpay_payment_failure` (PRESERVES 202612120006 DEDUP!)
-- -----------------------------------------------------------------------------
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
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_tx_id UUID := NULL;
    v_tx_owner UUID := NULL;
    v_tx_status TEXT := NULL;
    v_tx_sub TEXT := NULL;
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_ext_id TEXT := NULL;
    v_sub_superseded TEXT := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_sub TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_subscription_id, '')), '');
    v_clean_inv TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_invoice_id, '')), '');
    v_clean_pay TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_provider_payment_id, '')), '');
    v_resolved_sub TEXT := NULL;
    v_safe_plan TEXT := CASE WHEN p_plan_code IN ('FREE', 'PRO', 'BUSINESS') THEN p_plan_code ELSE 'FREE' END;
    v_suppress_notif BOOLEAN := COALESCE((p_metadata->>'suppress_notification')::boolean, FALSE);
    v_meta_mode TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_metadata->>'billing_mode', ''))), '');
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', v_meta_mode) AS rt;

    IF NOT EXISTS (SELECT 1 FROM auth.users AS u WHERE u.id = p_owner_id) THEN
        RAISE EXCEPTION 'OWNER_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    IF p_actor_type NOT IN ('SYSTEM', 'ADMIN', 'BILLING_WEBHOOK', 'MIGRATION') THEN
        RAISE EXCEPTION 'INVALID_ACTOR_TYPE' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    -- 1. Deduplicate by exact provider_payment_id first
    IF v_clean_pay IS NOT NULL THEN
        SELECT pt.id, pt.owner_id, pt.status, pt.provider_subscription_id
        INTO v_tx_id, v_tx_owner, v_tx_status, v_tx_sub
        FROM public.payment_transactions AS pt
        WHERE pt.provider_payment_id = v_clean_pay
        FOR UPDATE;
        IF FOUND THEN
            IF v_tx_owner <> p_owner_id THEN
                RAISE EXCEPTION 'PAYMENT_REPLAY_DETECTED' USING ERRCODE = '42501';
            END IF;
            IF v_tx_status IN ('CAPTURED', 'PARTIALLY_REFUNDED', 'REFUNDED', 'DISPUTED') THEN
                RETURN QUERY SELECT v_tx_id, p_owner_id, v_tx_status;
                RETURN;
            END IF;
            IF v_tx_status = 'FAILED' THEN
                UPDATE public.payment_transactions AS pt
                SET provider_subscription_id = COALESCE(pt.provider_subscription_id, v_clean_sub),
                    provider_invoice_id = COALESCE(pt.provider_invoice_id, v_clean_inv),
                    metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('duplicate_failure_suppressed', TRUE),
                    updated_at = v_now
                WHERE pt.id = v_tx_id;

                IF v_clean_sub IS NOT NULL THEN
                    UPDATE public.payment_transactions AS pt
                    SET status = 'CANCELED',
                        metadata = pt.metadata || pg_catalog.jsonb_build_object(
                            'superseded_by_failed_transaction_id', v_tx_id,
                            'duplicate_failure_suppressed', TRUE
                        ),
                        updated_at = v_now
                    WHERE pt.owner_id = p_owner_id
                      AND pt.provider_subscription_id = v_clean_sub
                      AND pt.provider_payment_id IS NULL
                      AND pt.status IN ('CREATED', 'PENDING')
                      AND pt.id <> v_tx_id;
                END IF;

                v_resolved_sub := COALESCE(v_tx_sub, v_clean_sub);
                IF NOT v_suppress_notif AND v_resolved_sub IS NOT NULL THEN
                    SELECT us.plan_code, us.external_subscription_id, us.superseded_subscription_id
                    INTO v_sub_plan_code, v_sub_ext_id, v_sub_superseded
                    FROM public.user_subscriptions AS us
                    WHERE us.owner_id = p_owner_id;

                    IF v_resolved_sub <> COALESCE(v_sub_ext_id, '')
                       AND v_resolved_sub <> COALESCE(v_sub_superseded, '') THEN
                        PERFORM public.emit_billing_notification(
                            p_owner_id,
                            'upgrade_fail:tx:' || v_tx_id::text,
                            'RENEWAL_FAILED',
                            'ERROR',
                            'UPGRADE PAYMENT NOT COMPLETED',
                            'Your attempted upgrade payment failed. Your existing ' || COALESCE(v_sub_plan_code, 'current') || ' subscription and data remain untouched.',
                            '/cloud/billing'
                        );
                    END IF;
                END IF;

                RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
                RETURN;
            END IF;
        END IF;
    END IF;

    -- 2. Bind to open CREATED/PENDING checkout row
    IF v_tx_id IS NULL AND v_clean_sub IS NOT NULL THEN
        SELECT pt.id, pt.provider_subscription_id
        INTO v_tx_id, v_tx_sub
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.provider_subscription_id = v_clean_sub
          AND pt.provider_payment_id IS NULL
          AND pt.status IN ('CREATED', 'PENDING')
        ORDER BY pt.created_at DESC
        LIMIT 1
        FOR UPDATE;
    ELSIF v_tx_id IS NULL AND v_clean_sub IS NULL AND v_clean_pay IS NOT NULL THEN
        SELECT pt.id, pt.provider_subscription_id
        INTO v_tx_id, v_tx_sub
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.plan_code = v_safe_plan
          AND pt.provider_payment_id IS NULL
          AND pt.status IN ('CREATED', 'PENDING')
          AND pt.created_at >= v_now - INTERVAL '15 minutes'
        ORDER BY pt.created_at DESC
        LIMIT 1
        FOR UPDATE;
    END IF;

    -- 3. Reconcile concurrent browser/webhook failure callbacks
    IF v_tx_id IS NULL AND v_clean_sub IS NOT NULL THEN
        IF v_clean_pay IS NOT NULL THEN
            SELECT pt.id INTO v_tx_id
            FROM public.payment_transactions AS pt
            WHERE pt.owner_id = p_owner_id
              AND pt.provider_subscription_id = v_clean_sub
              AND pt.provider_payment_id IS NULL
              AND pt.status = 'FAILED'
              AND pt.updated_at >= v_now - INTERVAL '15 minutes'
            ORDER BY pt.updated_at DESC
            LIMIT 1
            FOR UPDATE;
            IF FOUND THEN
                UPDATE public.payment_transactions AS pt
                SET provider_payment_id = v_clean_pay,
                    provider_invoice_id = COALESCE(pt.provider_invoice_id, v_clean_inv),
                    failure_code = COALESCE(NULLIF(pt.failure_code, ''), pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80)),
                    failure_reason = COALESCE(NULLIF(pt.failure_reason, ''), pg_catalog.left(COALESCE(p_failure_reason, 'Payment failed.'), 300)),
                    metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('duplicate_failure_suppressed', TRUE),
                    updated_at = v_now
                WHERE pt.id = v_tx_id;
                RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
                RETURN;
            END IF;
        ELSE
            SELECT pt.id INTO v_tx_id
            FROM public.payment_transactions AS pt
            WHERE pt.owner_id = p_owner_id
              AND pt.provider_subscription_id = v_clean_sub
              AND pt.status = 'FAILED'
              AND pt.updated_at >= v_now - INTERVAL '15 minutes'
            ORDER BY pt.updated_at DESC
            LIMIT 1
            FOR UPDATE;
            IF FOUND THEN
                UPDATE public.payment_transactions AS pt
                SET provider_invoice_id = COALESCE(pt.provider_invoice_id, v_clean_inv),
                    metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('duplicate_failure_suppressed', TRUE),
                    updated_at = v_now
                WHERE pt.id = v_tx_id;
                RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
                RETURN;
            END IF;
        END IF;
    ELSIF v_tx_id IS NULL AND v_clean_sub IS NULL AND v_clean_pay IS NOT NULL THEN
        SELECT pt.id INTO v_tx_id
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.plan_code = v_safe_plan
          AND pt.provider_payment_id IS NULL
          AND pt.status = 'FAILED'
          AND pt.updated_at >= v_now - INTERVAL '15 minutes'
        ORDER BY pt.updated_at DESC
        LIMIT 1
        FOR UPDATE;
        IF FOUND THEN
            UPDATE public.payment_transactions AS pt
            SET provider_payment_id = v_clean_pay,
                provider_invoice_id = COALESCE(pt.provider_invoice_id, v_clean_inv),
                failure_code = COALESCE(NULLIF(pt.failure_code, ''), pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80)),
                failure_reason = COALESCE(NULLIF(pt.failure_reason, ''), pg_catalog.left(COALESCE(p_failure_reason, 'Payment failed.'), 300)),
                metadata = pt.metadata || COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('duplicate_failure_suppressed', TRUE),
                updated_at = v_now
            WHERE pt.id = v_tx_id;
            RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
            RETURN;
        END IF;
    END IF;

    v_resolved_sub := COALESCE(v_clean_sub, v_tx_sub);

    IF v_tx_id IS NOT NULL THEN
        UPDATE public.payment_transactions AS pt
        SET provider_subscription_id = COALESCE(pt.provider_subscription_id, v_clean_sub),
            provider_payment_id = COALESCE(v_clean_pay, pt.provider_payment_id),
            provider_invoice_id = COALESCE(v_clean_inv, pt.provider_invoice_id),
            status = CASE
                WHEN pt.status IN ('CAPTURED', 'PARTIALLY_REFUNDED', 'REFUNDED', 'DISPUTED') THEN pt.status
                ELSE 'FAILED'
            END,
            failure_code = CASE
                WHEN pt.status IN ('CAPTURED', 'PARTIALLY_REFUNDED', 'REFUNDED', 'DISPUTED') THEN pt.failure_code
                ELSE pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80)
            END,
            failure_reason = CASE
                WHEN pt.status IN ('CAPTURED', 'PARTIALLY_REFUNDED', 'REFUNDED', 'DISPUTED') THEN pt.failure_reason
                ELSE pg_catalog.left(COALESCE(p_failure_reason, 'Payment failed.'), 300)
            END,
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
            v_is_test,
            v_resolved_sub,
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

    SELECT us.plan_code, us.status, us.external_subscription_id, us.superseded_subscription_id
    INTO v_sub_plan_code, v_sub_status, v_sub_ext_id, v_sub_superseded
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
            'test_mode', v_is_test,
            'environment', v_env_name,
            'attempted_plan_code', v_safe_plan,
            'transaction_id', v_tx_id,
            'provider_subscription_id', v_resolved_sub,
            'provider_invoice_id', v_clean_inv,
            'provider_payment_id', v_clean_pay,
            'failure_code', pg_catalog.left(COALESCE(p_failure_code, 'PAYMENT_FAILED'), 80)
        )
    );

    IF NOT v_suppress_notif
       AND v_tx_id IS NOT NULL
       AND v_resolved_sub IS NOT NULL
       AND v_resolved_sub <> COALESCE(v_sub_ext_id, '')
       AND v_resolved_sub <> COALESCE(v_sub_superseded, '') THEN
        PERFORM public.emit_billing_notification(
            p_owner_id,
            'upgrade_fail:tx:' || v_tx_id::text,
            'RENEWAL_FAILED',
            'ERROR',
            'UPGRADE PAYMENT NOT COMPLETED',
            'Your attempted upgrade payment failed. Your existing ' || COALESCE(v_sub_plan_code, 'current') || ' subscription and data remain untouched.',
            '/cloud/billing'
        );
    END IF;

    RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
END;
$$;

-- -----------------------------------------------------------------------------
-- 14. NEW RPC: `public.apply_razorpay_refund_event(...)`
--     Official Razorpay refund lifecycle: `refund.created` (PENDING),
--     `refund.processed` (PROCESSED), `refund.failed` (FAILED).
--     * Per-`provider_refund_id` deduplication prevents double-counting.
--     * Cumulative sum computed authoritatively from PROCESSED rows ONLY.
--     * Partial refunds NEVER revoke an active subscription.
--     * Full refunds check Historical Payment Guard before revoking entitlements:
--         - Newer subscription or newer captured renewal -> untouched!
--         - Current active subscription -> non-destructive downgrade (restores
--           BETA_GRANDFATHERED PRO if beta, else FREE/EXPIRED) + queues immediate
--           Razorpay subscription cancellation to stop future recurring charges!
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.apply_razorpay_refund_event(
    p_provider_refund_id TEXT,
    p_provider_payment_id TEXT,
    p_refund_amount_minor INTEGER,
    p_currency_code TEXT DEFAULT 'INR',
    p_refund_status TEXT DEFAULT 'PENDING',
    p_speed_requested TEXT DEFAULT '',
    p_speed_processed TEXT DEFAULT '',
    p_acquirer_arn TEXT DEFAULT '',
    p_failure_reason TEXT DEFAULT '',
    p_provider_created_at TIMESTAMPTZ DEFAULT NULL,
    p_actor_id TEXT DEFAULT 'razorpay-webhook',
    p_metadata JSONB DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    refund_id UUID,
    payment_transaction_id UUID,
    owner_id UUID,
    refund_status TEXT,
    cumulative_refunded_minor INTEGER,
    transaction_status TEXT,
    subscription_revoked BOOLEAN,
    subscription_to_cancel TEXT,
    processing_note TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_rfnd TEXT := pg_catalog.btrim(COALESCE(p_provider_refund_id, ''));
    v_clean_pay TEXT := pg_catalog.btrim(COALESCE(p_provider_payment_id, ''));
    v_clean_st TEXT := pg_catalog.upper(pg_catalog.btrim(COALESCE(p_refund_status, 'PENDING')));
    v_meta_mode TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_metadata->>'billing_mode', ''))), '');

    v_tx_id UUID := NULL;
    v_tx_owner UUID := NULL;
    v_tx_plan TEXT := NULL;
    v_tx_sub TEXT := NULL;
    v_tx_amt INTEGER := 0;
    v_tx_status TEXT := NULL;
    v_tx_created TIMESTAMPTZ := NULL;
    v_tx_period_end TIMESTAMPTZ := NULL;
    v_tx_is_test BOOLEAN := FALSE;

    v_rf_id UUID := NULL;
    v_rf_prev_status TEXT := NULL;
    v_rf_prev_pay TEXT := NULL;
    v_rf_effective_status TEXT := 'PENDING';

    v_cum_processed INTEGER := 0;
    v_pending_cnt INTEGER := 0;
    v_failed_cnt INTEGER := 0;
    v_new_tx_refund_status TEXT := 'NONE';
    v_new_tx_status TEXT := 'CAPTURED';

    v_sub_found BOOLEAN := FALSE;
    v_sub_plan TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_beta BOOLEAN := FALSE;
    v_sub_provider TEXT := NULL;
    v_sub_ext_id TEXT := NULL;
    v_newer_paid_exists BOOLEAN := FALSE;
    v_sub_revoked BOOLEAN := FALSE;
    v_sub_to_cancel TEXT := NULL;
    v_note TEXT := 'Refund event recorded';
    v_audit_action TEXT := 'PAYMENT_REFUND_PENDING';
    v_status_changed BOOLEAN := FALSE;
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', v_meta_mode) AS rt;

    IF pg_catalog.char_length(v_clean_rfnd) < 6 OR v_clean_rfnd NOT LIKE 'rfnd_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_REFUND_ID' USING ERRCODE = '22023';
    END IF;

    IF pg_catalog.char_length(v_clean_pay) < 6 OR v_clean_pay NOT LIKE 'pay_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_PAYMENT_ID' USING ERRCODE = '22023';
    END IF;

    IF p_currency_code <> 'INR' THEN
        RAISE EXCEPTION 'UNSUPPORTED_CURRENCY' USING ERRCODE = '22023';
    END IF;

    IF p_refund_amount_minor IS NULL OR p_refund_amount_minor <= 0 THEN
        RAISE EXCEPTION 'INVALID_REFUND_AMOUNT' USING ERRCODE = '22023';
    END IF;

    IF v_clean_st NOT IN ('PENDING', 'PROCESSED', 'FAILED') THEN
        RAISE EXCEPTION 'INVALID_REFUND_STATUS' USING ERRCODE = '22023';
    END IF;

    -- Locate parent payment transaction first
    SELECT
        pt.id, pt.owner_id, pt.plan_code, pt.provider_subscription_id,
        pt.amount_minor, pt.status, pt.created_at, pt.billing_period_end, pt.is_test_mode
    INTO
        v_tx_id, v_tx_owner, v_tx_plan, v_tx_sub,
        v_tx_amt, v_tx_status, v_tx_created, v_tx_period_end, v_tx_is_test
    FROM public.payment_transactions AS pt
    WHERE pt.provider_payment_id = v_clean_pay;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            NULL::UUID, NULL::UUID, NULL::UUID, v_clean_st, 0, NULL::TEXT, FALSE, NULL::TEXT,
            'Parent payment transaction not found for refund event'::TEXT;
        RETURN;
    END IF;

    -- Enforce environment parity between runtime and original payment record
    IF v_tx_is_test IS DISTINCT FROM v_is_test THEN
        RAISE EXCEPTION 'PAYMENT_ENVIRONMENT_MISMATCH' USING ERRCODE = '42501';
    END IF;

    -- Serialize all billing/refund mutations per owner
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_tx_owner::text, 6102));

    -- Re-lock parent transaction under advisory lock
    SELECT
        pt.amount_minor, pt.status, pt.provider_subscription_id
    INTO v_tx_amt, v_tx_status, v_tx_sub
    FROM public.payment_transactions AS pt
    WHERE pt.id = v_tx_id
    FOR UPDATE;

    -- Upsert idempotent `payment_refunds` row with monotonic terminal PROCESSED protection
    SELECT pr.id, pr.status, pr.provider_payment_id
    INTO v_rf_id, v_rf_prev_status, v_rf_prev_pay
    FROM public.payment_refunds AS pr
    WHERE pr.provider_refund_id = v_clean_rfnd
    FOR UPDATE;

    IF FOUND THEN
        IF v_rf_prev_pay <> v_clean_pay THEN
            RAISE EXCEPTION 'REFUND_PAYMENT_MISMATCH' USING ERRCODE = '42501';
        END IF;
        -- Never regress PROCESSED back to PENDING or FAILED on delayed/out-of-order webhook!
        IF v_rf_prev_status = 'PROCESSED' THEN
            v_rf_effective_status := 'PROCESSED';
            v_status_changed := FALSE;
        ELSIF v_rf_prev_status = v_clean_st THEN
            v_rf_effective_status := v_clean_st;
            v_status_changed := FALSE;
        ELSE
            v_rf_effective_status := v_clean_st;
            v_status_changed := TRUE;
        END IF;

        UPDATE public.payment_refunds AS pr
        SET status = v_rf_effective_status,
            speed_requested = COALESCE(NULLIF(pg_catalog.left(COALESCE(p_speed_requested, ''), 40), ''), pr.speed_requested),
            speed_processed = COALESCE(NULLIF(pg_catalog.left(COALESCE(p_speed_processed, ''), 40), ''), pr.speed_processed),
            acquirer_arn = COALESCE(NULLIF(pg_catalog.left(COALESCE(p_acquirer_arn, ''), 128), ''), pr.acquirer_arn),
            failure_reason = CASE
                WHEN v_rf_effective_status = 'FAILED' THEN pg_catalog.left(COALESCE(NULLIF(p_failure_reason, ''), 'Refund failed at payment gateway.'), 300)
                ELSE pr.failure_reason
            END,
            metadata = pr.metadata || COALESCE(p_metadata, '{}'::jsonb),
            updated_at = v_now
        WHERE pr.id = v_rf_id;
    ELSE
        v_rf_effective_status := v_clean_st;
        v_status_changed := TRUE;
        INSERT INTO public.payment_refunds (
            owner_id,
            payment_transaction_id,
            provider,
            is_test_mode,
            provider_refund_id,
            provider_payment_id,
            amount_minor,
            currency_code,
            status,
            speed_requested,
            speed_processed,
            acquirer_arn,
            failure_reason,
            provider_created_at,
            metadata
        )
        VALUES (
            v_tx_owner,
            v_tx_id,
            'RAZORPAY',
            v_is_test,
            v_clean_rfnd,
            v_clean_pay,
            p_refund_amount_minor,
            'INR',
            v_rf_effective_status,
            pg_catalog.left(COALESCE(p_speed_requested, ''), 40),
            pg_catalog.left(COALESCE(p_speed_processed, ''), 40),
            pg_catalog.left(COALESCE(p_acquirer_arn, ''), 128),
            CASE
                WHEN v_rf_effective_status = 'FAILED' THEN pg_catalog.left(COALESCE(NULLIF(p_failure_reason, ''), 'Refund failed at payment gateway.'), 300)
                ELSE ''
            END,
            p_provider_created_at,
            COALESCE(p_metadata, '{}'::jsonb)
        )
        RETURNING id INTO v_rf_id;
    END IF;

    -- Recompute authoritative cumulative processed refund sum (ZERO double-counting!)
    SELECT
        COALESCE(pg_catalog.sum(CASE WHEN pr.status = 'PROCESSED' THEN pr.amount_minor ELSE 0 END), 0)::INTEGER,
        COALESCE(pg_catalog.sum(CASE WHEN pr.status = 'PENDING' THEN 1 ELSE 0 END), 0)::INTEGER,
        COALESCE(pg_catalog.sum(CASE WHEN pr.status = 'FAILED' THEN 1 ELSE 0 END), 0)::INTEGER
    INTO v_cum_processed, v_pending_cnt, v_failed_cnt
    FROM public.payment_refunds AS pr
    WHERE pr.payment_transaction_id = v_tx_id;

    -- Bound cumulative sum safely to payment amount
    IF v_tx_amt > 0 AND v_cum_processed > v_tx_amt THEN
        v_cum_processed := v_tx_amt;
    END IF;

    IF v_tx_amt > 0 AND v_cum_processed >= v_tx_amt THEN
        v_new_tx_refund_status := 'FULL';
        v_new_tx_status := 'REFUNDED';
    ELSIF v_cum_processed > 0 THEN
        v_new_tx_refund_status := 'PARTIAL';
        v_new_tx_status := CASE WHEN v_tx_status = 'DISPUTED' THEN 'DISPUTED' ELSE 'PARTIALLY_REFUNDED' END;
    ELSIF v_pending_cnt > 0 THEN
        v_new_tx_refund_status := 'PENDING';
        v_new_tx_status := v_tx_status;
    ELSIF v_failed_cnt > 0 THEN
        v_new_tx_refund_status := 'FAILED';
        v_new_tx_status := v_tx_status;
    ELSE
        v_new_tx_refund_status := 'NONE';
        v_new_tx_status := v_tx_status;
    END IF;

    UPDATE public.payment_transactions AS pt
    SET refunded_amount_minor = v_cum_processed,
        refund_status = v_new_tx_refund_status,
        status = v_new_tx_status,
        last_refund_at = v_now,
        updated_at = v_now
    WHERE pt.id = v_tx_id;

    -- Lock user_subscriptions to inspect active state & enforce Historical Payment Guard
    SELECT us.plan_code, us.status, us.beta_grandfathered, us.billing_provider, us.external_subscription_id
    INTO v_sub_plan, v_sub_status, v_sub_beta, v_sub_provider, v_sub_ext_id
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = v_tx_owner
    FOR UPDATE;
    v_sub_found := FOUND;

    -- Handle entitlement impact STRICTLY for FULL PROCESSED refunds!
    -- Pending, failed, and partial refunds NEVER revoke an active subscription!
    IF v_new_tx_refund_status = 'FULL' AND v_rf_effective_status = 'PROCESSED' THEN
        -- Historical Payment Guard: does a newer settled payment or different active subscription exist?
        SELECT EXISTS (
            SELECT 1
            FROM public.payment_transactions AS pt
            WHERE pt.owner_id = v_tx_owner
              AND pt.id <> v_tx_id
              AND pt.status IN ('CAPTURED', 'PARTIALLY_REFUNDED')
              AND pt.provider_subscription_id = v_tx_sub
              AND (
                  (pt.billing_period_end IS NOT NULL AND v_tx_period_end IS NOT NULL AND pt.billing_period_end > v_tx_period_end)
                  OR pt.created_at > v_tx_created
              )
        )
        INTO v_newer_paid_exists;

        IF v_sub_found
           AND v_sub_provider = 'RAZORPAY'
           AND v_tx_sub IS NOT NULL
           AND v_sub_ext_id = v_tx_sub
           AND v_sub_status IN ('ACTIVE', 'PAST_DUE', 'CANCELED')
           AND NOT v_newer_paid_exists THEN
            v_sub_revoked := TRUE;
            v_sub_to_cancel := v_tx_sub;

            IF COALESCE(v_sub_beta, FALSE) THEN
                UPDATE public.user_subscriptions AS us
                SET plan_code = 'PRO',
                    status = 'BETA_GRANDFATHERED',
                    is_test_subscription = FALSE,
                    billing_provider = 'BETA_COMPLIMENTARY',
                    external_subscription_id = NULL,
                    provider_status = 'NONE',
                    current_period_start = NULL,
                    current_period_end = NULL,
                    next_billing_at = NULL,
                    canceled_at = COALESCE(us.canceled_at, v_now),
                    cancel_at_period_end = FALSE,
                    downgrade_target_plan_code = NULL,
                    payment_retry_url = NULL,
                    superseded_subscription_id = v_tx_sub,
                    superseded_cancel_status = 'PENDING',
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_now), v_now),
                    updated_at = v_now
                WHERE us.owner_id = v_tx_owner;
            ELSE
                UPDATE public.user_subscriptions AS us
                SET plan_code = 'FREE',
                    status = 'EXPIRED',
                    is_test_subscription = FALSE,
                    billing_provider = 'NONE',
                    external_subscription_id = NULL,
                    provider_status = 'CANCELLED',
                    current_period_end = LEAST(COALESCE(us.current_period_end, v_now), v_now),
                    next_billing_at = NULL,
                    canceled_at = COALESCE(us.canceled_at, v_now),
                    cancel_at_period_end = FALSE,
                    downgrade_target_plan_code = NULL,
                    payment_retry_url = NULL,
                    superseded_subscription_id = v_tx_sub,
                    superseded_cancel_status = 'PENDING',
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_now), v_now),
                    updated_at = v_now
                WHERE us.owner_id = v_tx_owner;
            END IF;

            v_audit_action := 'SUBSCRIPTION_REVOKED_FULL_REFUND';
            v_note := 'Full refund processed; paid access revoked non-destructively (data & beta preserved) and subscription queued for immediate Razorpay cancellation';

            PERFORM public.emit_billing_notification(
                v_tx_owner,
                'refund_full:' || v_tx_id::text,
                'REFUND_FULL',
                'WARNING',
                'FULL REFUND PROCESSED — SUBSCRIPTION ENDED',
                CASE
                    WHEN COALESCE(v_sub_beta, FALSE) THEN 'Your full refund was processed and auto-renewal has been stopped. Your complimentary Closed Beta PRO access and all monitoring data remain intact.'
                    ELSE 'Your full refund was processed and auto-renewal has been stopped. Your account moved to the FREE plan with zero data deletion.'
                END,
                '/cloud/billing'
            );
        ELSE
            v_audit_action := 'HISTORICAL_PAYMENT_FULL_REFUND';
            v_note := 'Full refund recorded for historical/inactive payment; current active subscription untouched';
            IF v_status_changed THEN
                PERFORM public.emit_billing_notification(
                    v_tx_owner,
                    'refund_hist:' || v_clean_rfnd,
                    'REFUND_FULL',
                    'INFO',
                    'REFUND PROCESSED FOR PRIOR PAYMENT',
                    'A full refund for a previous billing cycle was processed. Your current active subscription remains unaffected.',
                    '/cloud/billing'
                );
            END IF;
        END IF;
    ELSIF v_new_tx_refund_status = 'PARTIAL' AND v_rf_effective_status = 'PROCESSED' THEN
        v_audit_action := 'PAYMENT_PARTIALLY_REFUNDED';
        v_note := 'Partial refund processed; active subscription preserved untouched';
        IF v_status_changed THEN
            PERFORM public.emit_billing_notification(
                v_tx_owner,
                'refund_part:' || v_clean_rfnd,
                'REFUND_PARTIAL',
                'INFO',
                'PARTIAL REFUND PROCESSED',
                'A partial refund was processed on your payment. Your subscription remains active with zero interruption.',
                '/cloud/billing'
            );
        END IF;
    ELSIF v_rf_effective_status = 'PENDING' THEN
        v_audit_action := 'PAYMENT_REFUND_PENDING';
        v_note := 'Refund initiated (PENDING); awaiting completion before updating refunded total';
        IF v_status_changed THEN
            PERFORM public.emit_billing_notification(
                v_tx_owner,
                'refund_pend:' || v_clean_rfnd,
                'REFUND_PENDING',
                'INFO',
                'REFUND INITIATED',
                'A refund has been initiated with Razorpay and is currently processing.',
                '/cloud/billing'
            );
        END IF;
    ELSIF v_rf_effective_status = 'FAILED' THEN
        v_audit_action := 'PAYMENT_REFUND_FAILED';
        v_note := 'Refund failed at gateway; payment and subscription state preserved';
        IF v_status_changed THEN
            PERFORM public.emit_billing_notification(
                v_tx_owner,
                'refund_fail:' || v_clean_rfnd,
                'REFUND_FAILED',
                'WARNING',
                'REFUND FAILED AT PAYMENT GATEWAY',
                'A refund attempt could not be completed by the bank/gateway. Your subscription and payment history remain intact.',
                '/cloud/billing'
            );
        END IF;
    END IF;

    IF v_status_changed THEN
        INSERT INTO public.subscription_audit_logs (
            owner_id, actor_type, actor_id, action,
            previous_plan_code, new_plan_code, previous_status, new_status, metadata
        )
        VALUES (
            v_tx_owner,
            'BILLING_WEBHOOK',
            pg_catalog.left(COALESCE(p_actor_id, 'razorpay-webhook'), 128),
            v_audit_action,
            v_sub_plan,
            CASE
                WHEN v_sub_revoked AND COALESCE(v_sub_beta, FALSE) THEN 'PRO'
                WHEN v_sub_revoked THEN 'FREE'
                ELSE v_sub_plan
            END,
            v_sub_status,
            CASE
                WHEN v_sub_revoked AND COALESCE(v_sub_beta, FALSE) THEN 'BETA_GRANDFATHERED'
                WHEN v_sub_revoked THEN 'EXPIRED'
                ELSE v_sub_status
            END,
            pg_catalog.jsonb_build_object(
                'provider', 'RAZORPAY',
                'test_mode', v_is_test,
                'environment', v_env_name,
                'provider_refund_id', v_clean_rfnd,
                'provider_payment_id', v_clean_pay,
                'refund_amount_minor', p_refund_amount_minor,
                'cumulative_refunded_minor', v_cum_processed,
                'payment_amount_minor', v_tx_amt,
                'refund_status', v_rf_effective_status,
                'transaction_refund_status', v_new_tx_refund_status,
                'subscription_revoked', v_sub_revoked,
                'subscription_to_cancel', v_sub_to_cancel
            )
        );
    END IF;

    RETURN QUERY SELECT
        v_rf_id,
        v_tx_id,
        v_tx_owner,
        v_rf_effective_status,
        v_cum_processed,
        v_new_tx_status,
        v_sub_revoked,
        v_sub_to_cancel,
        v_note;
END;
$$;

-- -----------------------------------------------------------------------------
-- 15. NEW RPC: `public.apply_razorpay_dispute_event(...)`
--     Handles all official Razorpay dispute events:
--       `payment.dispute.created`         -> OPEN (preserves paid access during review)
--       `payment.dispute.under_review`    -> UNDER_REVIEW
--       `payment.dispute.action_required` -> ACTION_REQUIRED
--       `payment.dispute.won`             -> WON (terminal; restores tx status, keeps sub!)
--       `payment.dispute.lost`            -> LOST (terminal; revokes current sub non-destructively
--                                            with Historical Payment Guard + queues cancel!)
--       `payment.dispute.closed`          -> CLOSED (preserves prior WON/LOST outcome!)
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.apply_razorpay_dispute_event(
    p_provider_dispute_id TEXT,
    p_provider_payment_id TEXT,
    p_dispute_amount_minor INTEGER,
    p_amount_deducted_minor INTEGER DEFAULT 0,
    p_currency_code TEXT DEFAULT 'INR',
    p_dispute_status TEXT DEFAULT 'OPEN',
    p_reason_code TEXT DEFAULT '',
    p_phase TEXT DEFAULT '',
    p_respond_by TIMESTAMPTZ DEFAULT NULL,
    p_provider_created_at TIMESTAMPTZ DEFAULT NULL,
    p_actor_id TEXT DEFAULT 'razorpay-webhook',
    p_metadata JSONB DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    dispute_id UUID,
    payment_transaction_id UUID,
    owner_id UUID,
    dispute_status TEXT,
    transaction_status TEXT,
    subscription_revoked BOOLEAN,
    subscription_to_cancel TEXT,
    processing_note TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_clean_disp TEXT := pg_catalog.btrim(COALESCE(p_provider_dispute_id, ''));
    v_clean_pay TEXT := pg_catalog.btrim(COALESCE(p_provider_payment_id, ''));
    v_clean_st TEXT := pg_catalog.upper(pg_catalog.btrim(COALESCE(p_dispute_status, 'OPEN')));
    v_meta_mode TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_metadata->>'billing_mode', ''))), '');

    v_tx_id UUID := NULL;
    v_tx_owner UUID := NULL;
    v_tx_sub TEXT := NULL;
    v_tx_status TEXT := NULL;
    v_tx_refund_status TEXT := 'NONE';
    v_tx_created TIMESTAMPTZ := NULL;
    v_tx_period_end TIMESTAMPTZ := NULL;
    v_tx_is_test BOOLEAN := FALSE;

    v_disp_id UUID := NULL;
    v_prev_disp_st TEXT := NULL;
    v_prev_disp_pay TEXT := NULL;
    v_eff_st TEXT := 'OPEN';
    v_status_changed BOOLEAN := FALSE;

    v_new_tx_status TEXT := NULL;
    v_sub_found BOOLEAN := FALSE;
    v_sub_plan TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_beta BOOLEAN := FALSE;
    v_sub_provider TEXT := NULL;
    v_sub_ext_id TEXT := NULL;
    v_newer_paid_exists BOOLEAN := FALSE;
    v_sub_revoked BOOLEAN := FALSE;
    v_sub_to_cancel TEXT := NULL;
    v_audit_action TEXT := 'PAYMENT_DISPUTE_OPENED';
    v_note TEXT := 'Dispute event recorded';
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', v_meta_mode) AS rt;

    IF pg_catalog.char_length(v_clean_disp) < 6 OR v_clean_disp NOT LIKE 'disp_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_DISPUTE_ID' USING ERRCODE = '22023';
    END IF;

    IF pg_catalog.char_length(v_clean_pay) < 6 OR v_clean_pay NOT LIKE 'pay_%' THEN
        RAISE EXCEPTION 'INVALID_PROVIDER_PAYMENT_ID' USING ERRCODE = '22023';
    END IF;

    IF p_currency_code <> 'INR' THEN
        RAISE EXCEPTION 'UNSUPPORTED_CURRENCY' USING ERRCODE = '22023';
    END IF;

    IF p_dispute_amount_minor IS NULL OR p_dispute_amount_minor <= 0 THEN
        RAISE EXCEPTION 'INVALID_DISPUTE_AMOUNT' USING ERRCODE = '22023';
    END IF;

    IF v_clean_st NOT IN ('OPEN', 'UNDER_REVIEW', 'ACTION_REQUIRED', 'WON', 'LOST', 'CLOSED') THEN
        RAISE EXCEPTION 'INVALID_DISPUTE_STATUS' USING ERRCODE = '22023';
    END IF;

    SELECT
        pt.id, pt.owner_id, pt.provider_subscription_id, pt.status, pt.refund_status,
        pt.created_at, pt.billing_period_end, pt.is_test_mode
    INTO
        v_tx_id, v_tx_owner, v_tx_sub, v_tx_status, v_tx_refund_status,
        v_tx_created, v_tx_period_end, v_tx_is_test
    FROM public.payment_transactions AS pt
    WHERE pt.provider_payment_id = v_clean_pay;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            NULL::UUID, NULL::UUID, NULL::UUID, v_clean_st, NULL::TEXT, FALSE, NULL::TEXT,
            'Parent payment transaction not found for dispute event'::TEXT;
        RETURN;
    END IF;

    IF v_tx_is_test IS DISTINCT FROM v_is_test THEN
        RAISE EXCEPTION 'PAYMENT_ENVIRONMENT_MISMATCH' USING ERRCODE = '42501';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_tx_owner::text, 6102));

    SELECT pt.status, pt.refund_status, pt.provider_subscription_id
    INTO v_tx_status, v_tx_refund_status, v_tx_sub
    FROM public.payment_transactions AS pt
    WHERE pt.id = v_tx_id
    FOR UPDATE;

    SELECT pd.id, pd.status, pd.provider_payment_id
    INTO v_disp_id, v_prev_disp_st, v_prev_disp_pay
    FROM public.payment_disputes AS pd
    WHERE pd.provider_dispute_id = v_clean_disp
    FOR UPDATE;

    IF FOUND THEN
        IF v_prev_disp_pay <> v_clean_pay THEN
            RAISE EXCEPTION 'DISPUTE_PAYMENT_MISMATCH' USING ERRCODE = '42501';
        END IF;

        -- Monotonic terminal state protection: WON and LOST can NEVER be regressed by
        -- delayed OPEN/UNDER_REVIEW/ACTION_REQUIRED or subsequent CLOSED notifications!
        IF v_prev_disp_st IN ('WON', 'LOST') THEN
            v_eff_st := v_prev_disp_st;
            v_status_changed := FALSE;
        ELSIF v_prev_disp_st = 'CLOSED' AND v_clean_st NOT IN ('WON', 'LOST') THEN
            v_eff_st := 'CLOSED';
            v_status_changed := FALSE;
        ELSIF v_prev_disp_st = v_clean_st THEN
            v_eff_st := v_clean_st;
            v_status_changed := FALSE;
        ELSE
            v_eff_st := v_clean_st;
            v_status_changed := TRUE;
        END IF;

        UPDATE public.payment_disputes AS pd
        SET status = v_eff_st,
            amount_deducted_minor = GREATEST(pd.amount_deducted_minor, GREATEST(0, COALESCE(p_amount_deducted_minor, 0))),
            reason_code = COALESCE(NULLIF(pg_catalog.left(COALESCE(p_reason_code, ''), 80), ''), pd.reason_code),
            phase = COALESCE(NULLIF(pg_catalog.left(COALESCE(p_phase, ''), 40), ''), pd.phase),
            respond_by = COALESCE(p_respond_by, pd.respond_by),
            resolved_at = CASE
                WHEN v_eff_st IN ('WON', 'LOST', 'CLOSED') THEN COALESCE(pd.resolved_at, v_now)
                ELSE pd.resolved_at
            END,
            metadata = pd.metadata || COALESCE(p_metadata, '{}'::jsonb),
            updated_at = v_now
        WHERE pd.id = v_disp_id;
    ELSE
        v_eff_st := v_clean_st;
        v_status_changed := TRUE;
        INSERT INTO public.payment_disputes (
            owner_id,
            payment_transaction_id,
            provider,
            is_test_mode,
            provider_dispute_id,
            provider_payment_id,
            amount_minor,
            amount_deducted_minor,
            currency_code,
            reason_code,
            phase,
            status,
            respond_by,
            provider_created_at,
            resolved_at,
            metadata
        )
        VALUES (
            v_tx_owner,
            v_tx_id,
            'RAZORPAY',
            v_is_test,
            v_clean_disp,
            v_clean_pay,
            p_dispute_amount_minor,
            GREATEST(0, COALESCE(p_amount_deducted_minor, 0)),
            'INR',
            pg_catalog.left(COALESCE(p_reason_code, ''), 80),
            pg_catalog.left(COALESCE(p_phase, ''), 40),
            v_eff_st,
            p_respond_by,
            p_provider_created_at,
            CASE WHEN v_eff_st IN ('WON', 'LOST', 'CLOSED') THEN v_now ELSE NULL END,
            COALESCE(p_metadata, '{}'::jsonb)
        )
        RETURNING id INTO v_disp_id;
    END IF;

    -- Derive updated payment_transactions.status safely without overwriting FULL refunds
    IF v_tx_refund_status = 'FULL' THEN
        v_new_tx_status := 'REFUNDED';
    ELSIF v_eff_st IN ('WON', 'CLOSED') THEN
        v_new_tx_status := CASE WHEN v_tx_refund_status = 'PARTIAL' THEN 'PARTIALLY_REFUNDED' ELSE 'CAPTURED' END;
    ELSE
        v_new_tx_status := 'DISPUTED';
    END IF;

    UPDATE public.payment_transactions AS pt
    SET dispute_status = v_eff_st,
        status = v_new_tx_status,
        last_dispute_at = v_now,
        updated_at = v_now
    WHERE pt.id = v_tx_id;

    SELECT us.plan_code, us.status, us.beta_grandfathered, us.billing_provider, us.external_subscription_id
    INTO v_sub_plan, v_sub_status, v_sub_beta, v_sub_provider, v_sub_ext_id
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = v_tx_owner
    FOR UPDATE;
    v_sub_found := FOUND;

    IF v_eff_st = 'LOST' THEN
        SELECT EXISTS (
            SELECT 1
            FROM public.payment_transactions AS pt
            WHERE pt.owner_id = v_tx_owner
              AND pt.id <> v_tx_id
              AND pt.status IN ('CAPTURED', 'PARTIALLY_REFUNDED')
              AND pt.provider_subscription_id = v_tx_sub
              AND (
                  (pt.billing_period_end IS NOT NULL AND v_tx_period_end IS NOT NULL AND pt.billing_period_end > v_tx_period_end)
                  OR pt.created_at > v_tx_created
              )
        )
        INTO v_newer_paid_exists;

        IF v_sub_found
           AND v_sub_provider = 'RAZORPAY'
           AND v_tx_sub IS NOT NULL
           AND v_sub_ext_id = v_tx_sub
           AND v_sub_status IN ('ACTIVE', 'PAST_DUE', 'CANCELED')
           AND NOT v_newer_paid_exists THEN
            v_sub_revoked := TRUE;
            v_sub_to_cancel := v_tx_sub;

            IF COALESCE(v_sub_beta, FALSE) THEN
                UPDATE public.user_subscriptions AS us
                SET plan_code = 'PRO',
                    status = 'BETA_GRANDFATHERED',
                    is_test_subscription = FALSE,
                    billing_provider = 'BETA_COMPLIMENTARY',
                    external_subscription_id = NULL,
                    provider_status = 'NONE',
                    current_period_start = NULL,
                    current_period_end = NULL,
                    next_billing_at = NULL,
                    canceled_at = COALESCE(us.canceled_at, v_now),
                    cancel_at_period_end = FALSE,
                    downgrade_target_plan_code = NULL,
                    payment_retry_url = NULL,
                    superseded_subscription_id = v_tx_sub,
                    superseded_cancel_status = 'PENDING',
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_now), v_now),
                    updated_at = v_now
                WHERE us.owner_id = v_tx_owner;
            ELSE
                UPDATE public.user_subscriptions AS us
                SET plan_code = 'FREE',
                    status = 'EXPIRED',
                    is_test_subscription = FALSE,
                    billing_provider = 'NONE',
                    external_subscription_id = NULL,
                    provider_status = 'CANCELLED',
                    current_period_end = LEAST(COALESCE(us.current_period_end, v_now), v_now),
                    next_billing_at = NULL,
                    canceled_at = COALESCE(us.canceled_at, v_now),
                    cancel_at_period_end = FALSE,
                    downgrade_target_plan_code = NULL,
                    payment_retry_url = NULL,
                    superseded_subscription_id = v_tx_sub,
                    superseded_cancel_status = 'PENDING',
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_now), v_now),
                    updated_at = v_now
                WHERE us.owner_id = v_tx_owner;
            END IF;

            v_audit_action := 'SUBSCRIPTION_REVOKED_DISPUTE_LOST';
            v_note := 'Dispute lost; active subscription revoked non-destructively (data & beta preserved) and Razorpay subscription queued for cancellation';

            PERFORM public.emit_billing_notification(
                v_tx_owner,
                'dispute_lost:' || v_clean_disp,
                'DISPUTE_LOST',
                'ERROR',
                'PAYMENT DISPUTE LOST — SUBSCRIPTION ENDED',
                CASE
                    WHEN COALESCE(v_sub_beta, FALSE) THEN 'A chargeback dispute was resolved against the charge. Auto-renewal has been halted while your complimentary Closed Beta PRO access and monitoring data remain preserved.'
                    ELSE 'A chargeback dispute was resolved against the charge. Auto-renewal has been halted and your account moved to FREE with zero data deletion.'
                END,
                '/cloud/billing'
            );
        ELSE
            v_audit_action := 'HISTORICAL_PAYMENT_DISPUTE_LOST';
            v_note := 'Dispute lost on historical/inactive payment; current active subscription untouched';
            IF v_status_changed THEN
                PERFORM public.emit_billing_notification(
                    v_tx_owner,
                    'dispute_lost_hist:' || v_clean_disp,
                    'DISPUTE_LOST',
                    'WARNING',
                    'PRIOR PAYMENT DISPUTE RESOLVED (LOST)',
                    'A dispute on a historical billing cycle closed as lost. Your current active subscription remains unaffected.',
                    '/cloud/billing'
                );
            END IF;
        END IF;
    ELSIF v_eff_st = 'WON' THEN
        v_audit_action := 'PAYMENT_DISPUTE_WON';
        v_note := 'Payment dispute won; payment status restored and subscription preserved';
        IF v_status_changed THEN
            PERFORM public.emit_billing_notification(
                v_tx_owner,
                'dispute_won:' || v_clean_disp,
                'DISPUTE_WON',
                'INFO',
                'PAYMENT DISPUTE RESOLVED (WON)',
                'The payment dispute has been resolved in favor of the charge. Your subscription remains active.',
                '/cloud/billing'
            );
        END IF;
    ELSIF v_eff_st = 'CLOSED' THEN
        v_audit_action := 'PAYMENT_DISPUTE_CLOSED';
        v_note := 'Payment dispute closed without loss; subscription preserved';
        IF v_status_changed THEN
            PERFORM public.emit_billing_notification(
                v_tx_owner,
                'dispute_closed:' || v_clean_disp,
                'DISPUTE_CLOSED',
                'INFO',
                'PAYMENT DISPUTE CLOSED',
                'The payment dispute has been closed. Your subscription remains intact.',
                '/cloud/billing'
            );
        END IF;
    ELSIF v_eff_st = 'ACTION_REQUIRED' THEN
        v_audit_action := 'PAYMENT_DISPUTE_ACTION_REQUIRED';
        v_note := 'Payment dispute requires evidence review; active access preserved pending resolution';
        IF v_status_changed THEN
            PERFORM public.emit_billing_notification(
                v_tx_owner,
                'dispute_action:' || v_clean_disp,
                'DISPUTE_ACTION_REQUIRED',
                'WARNING',
                'PAYMENT DISPUTE — REVIEW IN PROGRESS',
                'A payment dispute requires additional review. Your monitoring data remains intact during resolution.',
                '/cloud/billing'
            );
        END IF;
    ELSIF v_eff_st = 'UNDER_REVIEW' THEN
        v_audit_action := 'PAYMENT_DISPUTE_UNDER_REVIEW';
        v_note := 'Payment dispute under bank review; active access preserved pending outcome';
    ELSE
        v_audit_action := 'PAYMENT_DISPUTE_OPENED';
        v_note := 'Payment dispute opened; active access preserved pending bank resolution';
        IF v_status_changed THEN
            PERFORM public.emit_billing_notification(
                v_tx_owner,
                'dispute_open:' || v_clean_disp,
                'DISPUTE_OPENED',
                'WARNING',
                'PAYMENT DISPUTE OPENED',
                'A dispute was opened on a payment. Access and monitoring data remain preserved while under review.',
                '/cloud/billing'
            );
        END IF;
    END IF;

    IF v_status_changed THEN
        INSERT INTO public.subscription_audit_logs (
            owner_id, actor_type, actor_id, action,
            previous_plan_code, new_plan_code, previous_status, new_status, metadata
        )
        VALUES (
            v_tx_owner,
            'BILLING_WEBHOOK',
            pg_catalog.left(COALESCE(p_actor_id, 'razorpay-webhook'), 128),
            v_audit_action,
            v_sub_plan,
            CASE
                WHEN v_sub_revoked AND COALESCE(v_sub_beta, FALSE) THEN 'PRO'
                WHEN v_sub_revoked THEN 'FREE'
                ELSE v_sub_plan
            END,
            v_sub_status,
            CASE
                WHEN v_sub_revoked AND COALESCE(v_sub_beta, FALSE) THEN 'BETA_GRANDFATHERED'
                WHEN v_sub_revoked THEN 'EXPIRED'
                ELSE v_sub_status
            END,
            pg_catalog.jsonb_build_object(
                'provider', 'RAZORPAY',
                'test_mode', v_is_test,
                'environment', v_env_name,
                'provider_dispute_id', v_clean_disp,
                'provider_payment_id', v_clean_pay,
                'dispute_amount_minor', p_dispute_amount_minor,
                'amount_deducted_minor', GREATEST(0, COALESCE(p_amount_deducted_minor, 0)),
                'reason_code', pg_catalog.left(COALESCE(p_reason_code, ''), 80),
                'phase', pg_catalog.left(COALESCE(p_phase, ''), 40),
                'dispute_status', v_eff_st,
                'respond_by', p_respond_by,
                'subscription_revoked', v_sub_revoked,
                'subscription_to_cancel', v_sub_to_cancel
            )
        );
    END IF;

    RETURN QUERY SELECT
        v_disp_id,
        v_tx_id,
        v_tx_owner,
        v_eff_st,
        v_new_tx_status,
        v_sub_revoked,
        v_sub_to_cancel,
        v_note;
END;
$$;

-- -----------------------------------------------------------------------------
-- 16. DUAL-MODE `process_razorpay_webhook_event` (EXACT 18-ARG SIGNATURE!)
--     Carries forward 100% of 202612120006 + 202612120007 and adds atomic
--     refund (`refund.*`, `payment.refunded`) & dispute (`payment.dispute.*`) routing!
-- -----------------------------------------------------------------------------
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
    v_is_test BOOLEAN := TRUE;
    v_env_name TEXT := 'production';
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
    v_fail_tx_id UUID := NULL;
    v_sub_found BOOLEAN := FALSE;
    v_sub_plan_code TEXT := NULL;
    v_sub_status TEXT := NULL;
    v_sub_beta BOOLEAN := FALSE;
    v_sub_provider TEXT := NULL;
    v_sub_ext_id TEXT := NULL;
    v_sub_prov_status TEXT := 'NONE';
    v_sub_period_end TIMESTAMPTZ := NULL;
    v_sub_last_ev TIMESTAMPTZ := NULL;
    v_sub_superseded TEXT := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_eff_ev_at TIMESTAMPTZ := COALESCE(p_event_created_at, v_now);
    v_status TEXT := 'PROCESSED';
    v_note TEXT := 'Processed successfully';
    v_meta_next_billing TIMESTAMPTZ := NULL;
    v_meta_prov_status TEXT := 'ACTIVE';
    v_meta_short_url TEXT := NULL;
    v_safe_retry_url TEXT := NULL;
    v_target_prov_status TEXT := 'PENDING';
    v_eff_period_end TIMESTAMPTZ := NULL;
    v_is_stale_failure BOOLEAN := FALSE;
    v_is_stale_cancel BOOLEAN := FALSE;
    v_closed_abandoned_tx INTEGER := 0;
    v_meta_mode TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_metadata->>'billing_mode', ''))), '');

    -- Refund / dispute parsed fields
    v_rf_id TEXT := NULL;
    v_rf_status TEXT := 'PENDING';
    v_rf_amount INTEGER := 0;
    v_rf_note TEXT := NULL;
    v_disp_id TEXT := NULL;
    v_disp_status TEXT := 'OPEN';
    v_disp_amount INTEGER := 0;
    v_disp_deducted INTEGER := 0;
    v_disp_respond_by TIMESTAMPTZ := NULL;
    v_disp_note TEXT := NULL;
BEGIN
    SELECT rt.is_test_mode, rt.environment_name
    INTO v_is_test, v_env_name
    FROM public.assert_billing_runtime_mode('LIFECYCLE', v_meta_mode) AS rt;

    IF pg_catalog.char_length(v_clean_event_id) < 6 THEN
        RAISE EXCEPTION 'INVALID_WEBHOOK_EVENT_ID' USING ERRCODE = '22023';
    END IF;

    IF p_metadata IS NOT NULL THEN
        IF NULLIF(pg_catalog.btrim(COALESCE(p_metadata->>'next_billing_at', '')), '') IS NOT NULL THEN
            BEGIN
                v_meta_next_billing := (p_metadata->>'next_billing_at')::TIMESTAMPTZ;
            EXCEPTION WHEN OTHERS THEN
                v_meta_next_billing := NULL;
            END;
        END IF;
        v_meta_prov_status := COALESCE(NULLIF(pg_catalog.upper(pg_catalog.btrim(COALESCE(p_metadata->>'provider_status', ''))), ''), 'ACTIVE');
        v_meta_short_url := NULLIF(pg_catalog.btrim(COALESCE(p_metadata->>'invoice_short_url', p_metadata->>'short_url', '')), '');
        v_safe_retry_url := public.sanitize_razorpay_hosted_url(v_meta_short_url);
    END IF;

    -- 2. Atomic duplicate-event lock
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
        UPDATE public.billing_webhook_events AS bwe
        SET processing_status = 'RECEIVED',
            processing_note = 'Retrying previously failed webhook delivery'
        WHERE bwe.id = v_event_uuid;
    END IF;

    -- 3. Authoritative server-side owner & plan resolution
    IF v_clean_pay IS NOT NULL THEN
        SELECT pt.owner_id, pt.plan_code, COALESCE(v_clean_sub, pt.provider_subscription_id)
        INTO v_tx_owner, v_tx_plan, v_clean_sub
        FROM public.payment_transactions AS pt
        WHERE pt.provider_payment_id = v_clean_pay
        LIMIT 1;
        IF FOUND THEN
            v_owner := v_tx_owner;
            IF v_tx_plan IN ('PRO', 'BUSINESS') THEN
                v_plan := v_tx_plan;
            END IF;
        END IF;
    END IF;

    IF v_owner IS NULL AND v_clean_sub IS NOT NULL THEN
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
               OR us.superseded_subscription_id = v_clean_sub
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
        v_note := 'No matching customer subscription or payment record found for webhook event';
        UPDATE public.billing_webhook_events AS bwe
        SET processing_status = v_status,
            processing_note = v_note,
            processed_at = v_now
        WHERE bwe.id = v_event_uuid;

        RETURN QUERY SELECT v_event_uuid, FALSE, v_status, v_note;
        RETURN;
    END IF;

    UPDATE public.billing_webhook_events AS bwe
    SET owner_id = v_owner,
        provider_subscription_id = COALESCE(bwe.provider_subscription_id, v_clean_sub)
    WHERE bwe.id = v_event_uuid;

    -- 4. Route verified webhook event types strictly
    IF v_clean_event_type IN ('subscription.authenticated', 'subscription.activated') THEN
        v_status := 'IGNORED';
        v_note := 'Mandate/activation event logged only; awaiting verified captured payment and paid invoice before enabling entitlements';

    ELSIF v_clean_event_type IN ('subscription.charged', 'payment.captured', 'invoice.paid') THEN
        IF COALESCE(p_provider_status_verified, FALSE)
           AND v_plan IN ('PRO', 'BUSINESS')
           AND v_clean_plan_id IS NOT NULL
           AND v_clean_sub IS NOT NULL
           AND v_clean_inv IS NOT NULL
           AND v_clean_pay IS NOT NULL THEN
            PERFORM 1 FROM public.apply_razorpay_verified_charge_v2(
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
                v_meta_next_billing,
                v_meta_prov_status,
                v_meta_short_url,
                p_event_created_at,
                'BILLING_WEBHOOK',
                v_clean_event_id,
                COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object(
                    'webhook_event', v_clean_event_type,
                    'billing_mode', CASE WHEN v_is_test THEN 'test' ELSE 'live' END
                )
            );
            v_note := 'Verified captured payment & paid invoice confirmed; subscription activated or renewed via webhook';
        ELSE
            v_status := 'IGNORED';
            v_note := 'Charge event lacked verified captured payment, paid invoice, or matching plan; activation withheld';
        END IF;

    ELSIF v_clean_event_type IN ('refund.created', 'refund.processed', 'refund.failed', 'payment.refunded') THEN
        v_rf_id := NULLIF(pg_catalog.btrim(COALESCE(p_metadata->>'provider_refund_id', '')), '');
        v_rf_amount := GREATEST(0, COALESCE(p_amount_minor, 0));
        v_rf_status := CASE
            WHEN v_clean_event_type = 'refund.failed' THEN 'FAILED'
            WHEN v_clean_event_type IN ('refund.processed', 'payment.refunded') THEN 'PROCESSED'
            ELSE COALESCE(NULLIF(pg_catalog.upper(pg_catalog.btrim(COALESCE(p_metadata->>'refund_status', ''))), ''), 'PENDING')
        END;

        IF COALESCE(p_provider_status_verified, FALSE)
           AND v_rf_id IS NOT NULL
           AND v_clean_pay IS NOT NULL
           AND v_rf_amount > 0 THEN
            SELECT r.processing_note
            INTO v_rf_note
            FROM public.apply_razorpay_refund_event(
                v_rf_id,
                v_clean_pay,
                v_rf_amount,
                COALESCE(NULLIF(p_currency_code, ''), 'INR'),
                v_rf_status,
                COALESCE(p_metadata->>'speed_requested', ''),
                COALESCE(p_metadata->>'speed_processed', ''),
                COALESCE(p_metadata->>'acquirer_arn', ''),
                COALESCE(NULLIF(p_failure_reason, ''), ''),
                p_event_created_at,
                v_clean_event_id,
                COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object(
                    'webhook_event', v_clean_event_type,
                    'billing_mode', CASE WHEN v_is_test THEN 'test' ELSE 'live' END
                )
            ) AS r;
            v_note := COALESCE(v_rf_note, 'Refund event processed');
        ELSE
            v_status := 'IGNORED';
            v_note := 'Refund event lacked verified refund ID, payment ID, or positive amount; ignored safely';
        END IF;

    ELSIF v_clean_event_type IN (
        'payment.dispute.created',
        'payment.dispute.under_review',
        'payment.dispute.action_required',
        'payment.dispute.won',
        'payment.dispute.lost',
        'payment.dispute.closed'
    ) THEN
        v_disp_id := NULLIF(pg_catalog.btrim(COALESCE(p_metadata->>'provider_dispute_id', '')), '');
        v_disp_amount := GREATEST(0, COALESCE(p_amount_minor, 0));
        v_disp_deducted := GREATEST(0, COALESCE((NULLIF(pg_catalog.btrim(COALESCE(p_metadata->>'amount_deducted_minor', '')), ''))::INTEGER, 0));
        v_disp_status := CASE
            WHEN v_clean_event_type = 'payment.dispute.won' THEN 'WON'
            WHEN v_clean_event_type = 'payment.dispute.lost' THEN 'LOST'
            WHEN v_clean_event_type = 'payment.dispute.closed' THEN 'CLOSED'
            WHEN v_clean_event_type = 'payment.dispute.under_review' THEN 'UNDER_REVIEW'
            WHEN v_clean_event_type = 'payment.dispute.action_required' THEN 'ACTION_REQUIRED'
            ELSE 'OPEN'
        END;
        IF NULLIF(pg_catalog.btrim(COALESCE(p_metadata->>'respond_by', '')), '') IS NOT NULL THEN
            BEGIN
                v_disp_respond_by := (p_metadata->>'respond_by')::TIMESTAMPTZ;
            EXCEPTION WHEN OTHERS THEN
                v_disp_respond_by := NULL;
            END;
        END IF;

        IF COALESCE(p_provider_status_verified, FALSE)
           AND v_disp_id IS NOT NULL
           AND v_clean_pay IS NOT NULL
           AND v_disp_amount > 0 THEN
            SELECT d.processing_note
            INTO v_disp_note
            FROM public.apply_razorpay_dispute_event(
                v_disp_id,
                v_clean_pay,
                v_disp_amount,
                v_disp_deducted,
                COALESCE(NULLIF(p_currency_code, ''), 'INR'),
                v_disp_status,
                COALESCE(p_metadata->>'reason_code', ''),
                COALESCE(p_metadata->>'phase', ''),
                v_disp_respond_by,
                p_event_created_at,
                v_clean_event_id,
                COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object(
                    'webhook_event', v_clean_event_type,
                    'billing_mode', CASE WHEN v_is_test THEN 'test' ELSE 'live' END
                )
            ) AS d;
            v_note := COALESCE(v_disp_note, 'Dispute event processed');
        ELSE
            v_status := 'IGNORED';
            v_note := 'Dispute event lacked verified dispute ID, payment ID, or positive amount; ignored safely';
        END IF;

    ELSIF v_clean_event_type IN ('payment.failed', 'invoice.payment_failed', 'subscription.halted', 'subscription.pending') THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_owner::text, 6102));
        SELECT
            us.plan_code,
            us.status,
            us.beta_grandfathered,
            us.billing_provider,
            us.external_subscription_id,
            us.provider_status,
            us.current_period_end,
            us.last_billing_event_at,
            us.superseded_subscription_id
        INTO
            v_sub_plan_code,
            v_sub_status,
            v_sub_beta,
            v_sub_provider,
            v_sub_ext_id,
            v_sub_prov_status,
            v_sub_period_end,
            v_sub_last_ev,
            v_sub_superseded
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = v_owner
        FOR UPDATE;
        v_sub_found := FOUND;

        v_is_stale_failure := (
            v_sub_found
            AND v_sub_last_ev IS NOT NULL
            AND p_event_created_at IS NOT NULL
            AND p_event_created_at < v_sub_last_ev
        );

        SELECT rf.transaction_id
        INTO v_fail_tx_id
        FROM public.record_razorpay_payment_failure(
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
            COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object(
                'webhook_event', v_clean_event_type,
                'billing_mode', CASE WHEN v_is_test THEN 'test' ELSE 'live' END,
                'suppress_notification', v_is_stale_failure
            )
        ) AS rf;

        IF v_clean_sub IS NULL AND v_fail_tx_id IS NOT NULL THEN
            SELECT pt.provider_subscription_id
            INTO v_clean_sub
            FROM public.payment_transactions AS pt
            WHERE pt.id = v_fail_tx_id;
        END IF;

        IF v_is_stale_failure THEN
            v_status := 'IGNORED';
            v_note := 'Out-of-order stale failure event logged to history only; newer subscription state preserved';
        ELSIF v_sub_found
           AND v_clean_sub IS NOT NULL
           AND v_sub_provider = 'RAZORPAY'
           AND v_sub_ext_id = v_clean_sub THEN
            v_target_prov_status := CASE
                WHEN v_clean_event_type = 'subscription.halted' THEN 'HALTED'
                WHEN v_sub_prov_status = 'HALTED' THEN 'HALTED'
                ELSE 'PENDING'
            END;
            v_eff_period_end := COALESCE(v_sub_period_end, p_current_period_end);

            UPDATE public.user_subscriptions AS us
            SET status = 'PAST_DUE',
                provider_status = v_target_prov_status,
                next_billing_at = CASE WHEN v_target_prov_status = 'HALTED' THEN NULL ELSE COALESCE(v_meta_next_billing, us.next_billing_at) END,
                payment_retry_url = COALESCE(v_safe_retry_url, us.payment_retry_url),
                last_failure_code = pg_catalog.left(COALESCE(NULLIF(p_failure_code, ''), pg_catalog.upper(v_clean_event_type)), 80),
                last_failure_reason = pg_catalog.left(COALESCE(NULLIF(p_failure_reason, ''), 'Recurring payment failed; Razorpay retry handling active.'), 300),
                last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_eff_ev_at), v_eff_ev_at),
                updated_at = v_now
            WHERE us.owner_id = v_owner;

            IF v_target_prov_status = 'HALTED' AND v_sub_prov_status <> 'HALTED' THEN
                INSERT INTO public.subscription_audit_logs (
                    owner_id, actor_type, actor_id, action,
                    previous_plan_code, new_plan_code, previous_status, new_status, metadata
                )
                VALUES (
                    v_owner, 'BILLING_WEBHOOK', v_clean_event_id, 'SUBSCRIPTION_HALTED',
                    v_sub_plan_code, v_sub_plan_code, v_sub_status, 'PAST_DUE',
                    pg_catalog.jsonb_build_object(
                        'provider_subscription_id', v_clean_sub,
                        'access_preserved_until', v_eff_period_end
                    )
                );
            END IF;

            PERFORM public.emit_billing_notification(
                v_owner,
                CASE
                    WHEN v_target_prov_status = 'HALTED' THEN 'halted:' || v_clean_sub
                    WHEN v_fail_tx_id IS NOT NULL THEN 'retry:tx:' || v_fail_tx_id::text
                    ELSE 'retry:' || v_clean_sub || ':' || COALESCE(v_clean_inv, v_clean_pay, pg_catalog.to_char(v_now AT TIME ZONE 'UTC', 'YYYYMMDD'))
                END,
                CASE WHEN v_target_prov_status = 'HALTED' THEN 'HALTED' ELSE 'RENEWAL_FAILED' END,
                CASE WHEN v_target_prov_status = 'HALTED' THEN 'ERROR' ELSE 'WARNING' END,
                CASE
                    WHEN v_target_prov_status = 'HALTED' THEN 'SUBSCRIPTION HALTED — ACTION REQUIRED'
                    ELSE 'RENEWAL PAYMENT FAILED — AUTOMATIC RETRY ACTIVE'
                END,
                CASE
                    WHEN v_target_prov_status = 'HALTED' THEN 'All automatic renewal retries failed. Already-paid access remains active until your paid period ends; update payment method to restore uninterrupted access.'
                    ELSE 'Your renewal payment failed and Razorpay will automatically retry. Already-paid access stays active through your current billing period.'
                END,
                COALESCE(v_safe_retry_url, '/cloud/billing')
            );

            IF v_eff_period_end IS NULL OR v_eff_period_end <= v_now THEN
                PERFORM 1 FROM public.expire_overdue_subscriptions(v_owner);
                v_note := 'Failed renewal past paid period end; account downgraded cleanly with zero data loss';
            ELSE
                v_note := 'Failed renewal logged (' || v_target_prov_status || '); already-paid access preserved until current_period_end';
            END IF;
        ELSE
            IF v_clean_sub IS NOT NULL AND v_clean_sub <> COALESCE(v_sub_superseded, '') THEN
                PERFORM public.emit_billing_notification(
                    v_owner,
                    CASE
                        WHEN v_fail_tx_id IS NOT NULL THEN 'upgrade_fail:tx:' || v_fail_tx_id::text
                        ELSE 'upgrade_fail:' || COALESCE(v_clean_pay, v_clean_sub)
                    END,
                    'RENEWAL_FAILED',
                    'ERROR',
                    'UPGRADE PAYMENT NOT COMPLETED',
                    'Your attempted upgrade payment failed. Your existing ' || COALESCE(v_sub_plan_code, 'current') || ' subscription and data remain untouched.',
                    '/cloud/billing'
                );
            END IF;
            v_note := 'Failed checkout logged; existing subscription preserved untouched';
        END IF;

    ELSIF v_clean_event_type IN ('subscription.cancelled', 'subscription.completed') THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_owner::text, 6102));
        SELECT
            us.plan_code,
            us.status,
            us.beta_grandfathered,
            us.billing_provider,
            us.external_subscription_id,
            us.current_period_end,
            us.last_billing_event_at,
            us.superseded_subscription_id
        INTO
            v_sub_plan_code,
            v_sub_status,
            v_sub_beta,
            v_sub_provider,
            v_sub_ext_id,
            v_sub_period_end,
            v_sub_last_ev,
            v_sub_superseded
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = v_owner
        FOR UPDATE;
        v_sub_found := FOUND;

        v_is_stale_cancel := (
            v_sub_found
            AND v_sub_last_ev IS NOT NULL
            AND p_event_created_at IS NOT NULL
            AND p_event_created_at < v_sub_last_ev
        );

        IF v_clean_sub IS NOT NULL AND (v_sub_ext_id IS DISTINCT FROM v_clean_sub OR NOT v_is_stale_cancel) THEN
            UPDATE public.payment_transactions AS pt
            SET status = 'CANCELED',
                failure_code = CASE
                    WHEN pt.failure_code = '' THEN pg_catalog.upper(v_clean_event_type)
                    ELSE pt.failure_code
                END,
                failure_reason = CASE
                    WHEN pt.failure_reason = '' THEN 'Checkout subscription was canceled before payment capture.'
                    ELSE pt.failure_reason
                END,
                metadata = pt.metadata || pg_catalog.jsonb_build_object(
                    'canceled_via_webhook_event', v_clean_event_type,
                    'webhook_event_id', v_clean_event_id,
                    'abandoned_checkout_closed', TRUE
                ),
                updated_at = v_now
            WHERE pt.owner_id = v_owner
              AND pt.provider_subscription_id = v_clean_sub
              AND pt.status IN ('CREATED', 'PENDING', 'AUTHENTICATED');
            GET DIAGNOSTICS v_closed_abandoned_tx = ROW_COUNT;
        END IF;

        IF v_is_stale_cancel THEN
            IF v_clean_sub IS NOT NULL AND v_sub_ext_id IS DISTINCT FROM v_clean_sub AND v_closed_abandoned_tx > 0 THEN
                INSERT INTO public.subscription_audit_logs (
                    owner_id, actor_type, actor_id, action,
                    previous_plan_code, new_plan_code, previous_status, new_status, metadata
                )
                VALUES (
                    v_owner, 'BILLING_WEBHOOK', v_clean_event_id, 'ABANDONED_CHECKOUT_CANCELED',
                    v_sub_plan_code, v_sub_plan_code, v_sub_status, v_sub_status,
                    pg_catalog.jsonb_build_object(
                        'webhook_event', v_clean_event_type,
                        'provider_subscription_id', v_clean_sub,
                        'closed_checkout_rows', v_closed_abandoned_tx
                    )
                );
                v_status := 'PROCESSED';
                v_note := 'Abandoned checkout transaction closed via cancellation webhook; existing subscription preserved untouched';
            ELSE
                v_status := 'IGNORED';
                v_note := 'Out-of-order stale cancellation ignored; newer subscription state preserved';
            END IF;
        ELSIF v_sub_found AND v_clean_sub IS NOT NULL AND v_sub_superseded = v_clean_sub AND COALESCE(v_sub_ext_id, '') <> v_clean_sub THEN
            UPDATE public.user_subscriptions AS us
            SET superseded_cancel_status = 'CANCELED',
                updated_at = v_now
            WHERE us.owner_id = v_owner;
            v_status := 'IGNORED';
            v_note := 'Superseded subscription cancellation confirmed; newer active subscription untouched';
        ELSIF v_sub_found AND (v_clean_sub IS NULL OR v_sub_ext_id = v_clean_sub) THEN
            v_eff_period_end := COALESCE(p_current_period_end, v_sub_period_end);
            v_target_prov_status := CASE WHEN v_clean_event_type = 'subscription.completed' THEN 'COMPLETED' ELSE 'CANCELLED' END;

            IF v_eff_period_end IS NOT NULL AND v_eff_period_end > v_now THEN
                UPDATE public.user_subscriptions AS us
                SET status = 'CANCELED',
                    provider_status = v_target_prov_status,
                    cancel_at_period_end = TRUE,
                    canceled_at = COALESCE(us.canceled_at, v_now),
                    next_billing_at = NULL,
                    payment_retry_url = NULL,
                    downgrade_target_plan_code = CASE WHEN COALESCE(v_sub_beta, FALSE) THEN 'PRO' ELSE 'FREE' END,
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
                    pg_catalog.jsonb_build_object(
                        'webhook_event', v_clean_event_type,
                        'provider_subscription_id', v_clean_sub,
                        'access_preserved_until', v_eff_period_end
                    )
                );

                PERFORM public.emit_billing_notification(
                    v_owner,
                    'canceled:' || COALESCE(v_clean_sub, v_owner::text),
                    'CANCELED',
                    'WARNING',
                    'SUBSCRIPTION CANCELED — ACCESS ACTIVE UNTIL PERIOD END',
                    'Auto-renewal has ended. Your ' || v_sub_plan_code || ' features remain active through your already-paid billing period with zero data deletion.',
                    '/cloud/billing'
                );
                v_note := 'Subscription canceled; already-paid access preserved until current_period_end';
            ELSE
                UPDATE public.user_subscriptions AS us
                SET provider_status = v_target_prov_status,
                    cancel_at_period_end = TRUE,
                    canceled_at = COALESCE(us.canceled_at, v_now),
                    current_period_end = COALESCE(v_eff_period_end, v_now),
                    next_billing_at = NULL,
                    payment_retry_url = NULL,
                    last_billing_event_at = GREATEST(COALESCE(us.last_billing_event_at, v_eff_ev_at), v_eff_ev_at),
                    updated_at = v_now
                WHERE us.owner_id = v_owner;

                PERFORM 1 FROM public.expire_overdue_subscriptions(v_owner);
                v_note := 'Subscription ended at period expiry; downgraded non-destructively (customer data & beta preserved)';
            END IF;
        ELSIF v_closed_abandoned_tx > 0 THEN
            INSERT INTO public.subscription_audit_logs (
                owner_id, actor_type, actor_id, action,
                previous_plan_code, new_plan_code, previous_status, new_status, metadata
            )
            VALUES (
                v_owner, 'BILLING_WEBHOOK', v_clean_event_id, 'ABANDONED_CHECKOUT_CANCELED',
                v_sub_plan_code, v_sub_plan_code, v_sub_status, v_sub_status,
                pg_catalog.jsonb_build_object(
                    'webhook_event', v_clean_event_type,
                    'provider_subscription_id', v_clean_sub,
                    'closed_checkout_rows', v_closed_abandoned_tx
                )
            );
            v_status := 'PROCESSED';
            v_note := 'Abandoned checkout transaction closed via cancellation webhook; existing subscription untouched';
        ELSE
            v_status := 'IGNORED';
            v_note := 'Cancellation did not match active subscription or open checkout';
        END IF;

    ELSIF v_clean_event_type = 'subscription.updated' THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_owner::text, 6102));
        UPDATE public.user_subscriptions AS us
        SET next_billing_at = CASE WHEN us.cancel_at_period_end THEN NULL ELSE COALESCE(v_meta_next_billing, us.next_billing_at) END,
            last_reconciled_at = v_now,
            updated_at = v_now
        WHERE us.owner_id = v_owner
          AND v_clean_sub IS NOT NULL
          AND us.external_subscription_id = v_clean_sub;
        v_note := 'Subscription schedule metadata synchronized (no entitlement elevation without verified capture)';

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

-- -----------------------------------------------------------------------------
-- 17. STRICT RLS, FORCE RLS & LEAST-PRIVILEGE GRANTS (NEW TABLES + ALL RPCS)
-- -----------------------------------------------------------------------------
ALTER TABLE public.payment_refunds ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.payment_refunds FORCE ROW LEVEL SECURITY;

ALTER TABLE public.payment_disputes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.payment_disputes FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.payment_refunds FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.payment_disputes FROM PUBLIC, anon, authenticated, service_role;

-- Authenticated customers: strictly read-only on own refund & dispute rows (no DELETE/INSERT/UPDATE!)
DROP POLICY IF EXISTS payment_refunds_select_own ON public.payment_refunds;
CREATE POLICY payment_refunds_select_own
    ON public.payment_refunds
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

DROP POLICY IF EXISTS payment_disputes_select_own ON public.payment_disputes;
CREATE POLICY payment_disputes_select_own
    ON public.payment_disputes
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

GRANT SELECT (
    id, owner_id, payment_transaction_id, provider, is_test_mode,
    provider_refund_id, provider_payment_id, amount_minor, currency_code,
    status, speed_requested, speed_processed, acquirer_arn,
    failure_reason, provider_created_at, created_at, updated_at
) ON TABLE public.payment_refunds TO authenticated;

GRANT SELECT (
    id, owner_id, payment_transaction_id, provider, is_test_mode,
    provider_dispute_id, provider_payment_id, amount_minor, amount_deducted_minor,
    currency_code, reason_code, phase, status, respond_by,
    provider_created_at, resolved_at, created_at, updated_at
) ON TABLE public.payment_disputes TO authenticated;

-- Extend authenticated read-only column grants on `payment_transactions` for refund/dispute summary columns
GRANT SELECT (
    refunded_amount_minor, refund_status, dispute_status, last_refund_at, last_dispute_at
) ON TABLE public.payment_transactions TO authenticated;

-- Backend `service_role`: SELECT, INSERT, UPDATE ONLY on financial tables (NO DELETE!)
GRANT SELECT, INSERT, UPDATE ON TABLE public.payment_refunds TO service_role;
GRANT SELECT, INSERT, UPDATE ON TABLE public.payment_disputes TO service_role;

-- Explicit least-privilege `service_role`-only EXECUTE grants on ALL Phase 6D new & updated RPCs
REVOKE ALL ON FUNCTION public.assert_billing_runtime_mode(TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.assert_billing_runtime_mode(TEXT, TEXT) TO service_role;

REVOKE ALL ON FUNCTION public.reserve_razorpay_checkout_slot(UUID, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.reserve_razorpay_checkout_slot(UUID, TEXT, TEXT) TO service_role;

REVOKE ALL ON FUNCTION public.finalize_razorpay_checkout_slot(UUID, UUID, TEXT, BOOLEAN, TEXT, TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.finalize_razorpay_checkout_slot(UUID, UUID, TEXT, BOOLEAN, TEXT, TEXT, JSONB) TO service_role;

REVOKE ALL ON FUNCTION public.apply_razorpay_verified_charge_v2(
    UUID, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, BOOLEAN, BOOLEAN,
    TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, TIMESTAMPTZ, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.apply_razorpay_verified_charge_v2(
    UUID, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, BOOLEAN, BOOLEAN,
    TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, TIMESTAMPTZ, TEXT, TEXT, JSONB
) TO service_role;

REVOKE ALL ON FUNCTION public.schedule_razorpay_subscription_cancellation(UUID, TEXT, TEXT, TIMESTAMPTZ, TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.schedule_razorpay_subscription_cancellation(UUID, TEXT, TEXT, TIMESTAMPTZ, TEXT, JSONB) TO service_role;

REVOKE ALL ON FUNCTION public.mark_superseded_subscription_canceled(UUID, TEXT, BOOLEAN, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.mark_superseded_subscription_canceled(UUID, TEXT, BOOLEAN, TEXT) TO service_role;

REVOKE ALL ON FUNCTION public.sync_razorpay_subscription_snapshot(UUID, TEXT, TEXT, TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, BOOLEAN) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.sync_razorpay_subscription_snapshot(UUID, TEXT, TEXT, TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, BOOLEAN) TO service_role;

REVOKE ALL ON FUNCTION public.record_razorpay_payment_failure(
    UUID, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.record_razorpay_payment_failure(
    UUID, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB
) TO service_role;

REVOKE ALL ON FUNCTION public.apply_razorpay_refund_event(
    TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.apply_razorpay_refund_event(
    TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ, TEXT, JSONB
) TO service_role;

REVOKE ALL ON FUNCTION public.apply_razorpay_dispute_event(
    TEXT, TEXT, INTEGER, INTEGER, TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.apply_razorpay_dispute_event(
    TEXT, TEXT, INTEGER, INTEGER, TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, JSONB
) TO service_role;

REVOKE ALL ON FUNCTION public.process_razorpay_webhook_event(
    TEXT, TEXT, TEXT, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, TEXT, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.process_razorpay_webhook_event(
    TEXT, TEXT, TEXT, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, TEXT, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) TO service_role;
