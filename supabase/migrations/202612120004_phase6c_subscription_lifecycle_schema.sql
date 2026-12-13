-- =============================================================================
-- DIGITAL BLACK BOX — PHASE 6C SUBSCRIPTION LIFECYCLE SCHEMA & RPC MIGRATION
-- Target: Supabase PostgreSQL 15+ (single-transaction safe incremental migration).
--
-- PRESERVATION GUARANTEES:
--   * Previously applied migrations (202612100001 through 202612120003) remain
--     100% unmodified.
--   * Preserves all existing users, devices, credentials, telemetry, incidents,
--     payment history, active PRO/BUSINESS subscriptions, and BETA_GRANDFATHERED
--     complimentary PRO access.
--   * Zero silent deletion of customer data on cancellation, halt, or downgrade.
--   * Production test-payment fail-closed guard (`billing_runtime_config`) is
--     enforced in every Razorpay write/reconciliation RPC.
--   * PostgreSQL 15+ runtime hardened: empty search_path, #variable_conflict
--     use_column, zero RECORD variables, zero pg_catalog.{greatest,least,
--     coalesce,nullif}(, zero timezone('utc', now()).
--
-- DO NOT EXECUTE AGAINST PRODUCTION SUPABASE WITHOUT EXPLICIT OPERATOR APPROVAL.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. EXTEND `public.user_subscriptions` WITH LIFECYCLE TRACKING COLUMNS
-- -----------------------------------------------------------------------------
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
          AND t.relname = 'user_subscriptions'
          AND c.contype = 'c'
          AND pg_catalog.pg_get_constraintdef(c.oid) LIKE '%PAST_DUE%'
          AND pg_catalog.pg_get_constraintdef(c.oid) NOT LIKE '%EXPIRED%'
    LOOP
        EXECUTE pg_catalog.format('ALTER TABLE public.user_subscriptions DROP CONSTRAINT %I', v_con_name);
    END LOOP;
END;
$$;

ALTER TABLE public.user_subscriptions
    DROP CONSTRAINT IF EXISTS chk_user_subscriptions_status;

ALTER TABLE public.user_subscriptions
    ADD CONSTRAINT chk_user_subscriptions_status CHECK (
        status IN ('ACTIVE', 'TRIALING', 'PAST_DUE', 'CANCELED', 'EXPIRED', 'BETA_GRANDFATHERED')
    );

ALTER TABLE public.user_subscriptions
    ADD COLUMN IF NOT EXISTS provider_status TEXT NOT NULL DEFAULT 'NONE';

ALTER TABLE public.user_subscriptions
    DROP CONSTRAINT IF EXISTS chk_user_subscriptions_provider_status;

ALTER TABLE public.user_subscriptions
    ADD CONSTRAINT chk_user_subscriptions_provider_status CHECK (
        provider_status IN (
            'NONE', 'CREATED', 'AUTHENTICATED', 'ACTIVE',
            'PENDING', 'HALTED', 'CANCELLED', 'COMPLETED', 'EXPIRED', 'PAUSED'
        )
    );

ALTER TABLE public.user_subscriptions
    ADD COLUMN IF NOT EXISTS next_billing_at TIMESTAMPTZ;

ALTER TABLE public.user_subscriptions
    ADD COLUMN IF NOT EXISTS canceled_at TIMESTAMPTZ;

ALTER TABLE public.user_subscriptions
    ADD COLUMN IF NOT EXISTS renewal_count INTEGER NOT NULL DEFAULT 0
    CHECK (renewal_count >= 0);

ALTER TABLE public.user_subscriptions
    ADD COLUMN IF NOT EXISTS payment_retry_url TEXT
    CHECK (
        payment_retry_url IS NULL
        OR (
            pg_catalog.char_length(payment_retry_url) <= 512
            AND payment_retry_url ~ '^https://(rzp\.io|api\.razorpay\.com|pages\.razorpay\.com)/'
        )
    );

ALTER TABLE public.user_subscriptions
    ADD COLUMN IF NOT EXISTS last_failure_code TEXT NOT NULL DEFAULT ''
    CHECK (pg_catalog.char_length(last_failure_code) <= 80);

ALTER TABLE public.user_subscriptions
    ADD COLUMN IF NOT EXISTS last_failure_reason TEXT NOT NULL DEFAULT ''
    CHECK (pg_catalog.char_length(last_failure_reason) <= 300);

ALTER TABLE public.user_subscriptions
    ADD COLUMN IF NOT EXISTS superseded_subscription_id TEXT
    CHECK (
        superseded_subscription_id IS NULL
        OR pg_catalog.char_length(superseded_subscription_id) <= 128
    );

ALTER TABLE public.user_subscriptions
    ADD COLUMN IF NOT EXISTS superseded_cancel_status TEXT NOT NULL DEFAULT 'NONE';

ALTER TABLE public.user_subscriptions
    DROP CONSTRAINT IF EXISTS chk_user_subscriptions_superseded_cancel_status;

ALTER TABLE public.user_subscriptions
    ADD CONSTRAINT chk_user_subscriptions_superseded_cancel_status CHECK (
        superseded_cancel_status IN ('NONE', 'PENDING', 'CANCELED', 'RETRY_PENDING')
    );

ALTER TABLE public.user_subscriptions
    ADD COLUMN IF NOT EXISTS last_reconciled_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_user_subscriptions_expiry
    ON public.user_subscriptions (current_period_end)
    WHERE billing_provider = 'RAZORPAY' AND status IN ('ACTIVE', 'PAST_DUE', 'CANCELED');

CREATE INDEX IF NOT EXISTS idx_user_subscriptions_superseded_retry
    ON public.user_subscriptions (superseded_cancel_status)
    WHERE superseded_cancel_status IN ('PENDING', 'RETRY_PENDING');

-- Safe idempotent backfill for existing RAZORPAY subscriptions
UPDATE public.user_subscriptions AS us
SET provider_status = 'ACTIVE',
    next_billing_at = CASE
        WHEN COALESCE(us.cancel_at_period_end, FALSE) THEN NULL
        ELSE COALESCE(us.next_billing_at, us.current_period_end)
    END
WHERE us.billing_provider = 'RAZORPAY'
  AND us.status = 'ACTIVE'
  AND us.provider_status = 'NONE';

UPDATE public.user_subscriptions AS us
SET provider_status = 'PENDING'
WHERE us.billing_provider = 'RAZORPAY'
  AND us.status = 'PAST_DUE'
  AND us.provider_status = 'NONE';

UPDATE public.user_subscriptions AS us
SET provider_status = 'CANCELLED',
    next_billing_at = NULL
WHERE us.billing_provider = 'RAZORPAY'
  AND us.status = 'CANCELED'
  AND us.provider_status = 'NONE';

-- -----------------------------------------------------------------------------
-- 2. EXTEND `public.payment_transactions` WITH CYCLE & INVOICE RECEIPT FIELDS
-- -----------------------------------------------------------------------------
ALTER TABLE public.payment_transactions
    ADD COLUMN IF NOT EXISTS transaction_kind TEXT NOT NULL DEFAULT 'INITIAL';

ALTER TABLE public.payment_transactions
    DROP CONSTRAINT IF EXISTS chk_payment_transactions_kind;

ALTER TABLE public.payment_transactions
    ADD CONSTRAINT chk_payment_transactions_kind CHECK (
        transaction_kind IN ('INITIAL', 'RENEWAL', 'UPGRADE', 'RETRY_RECOVERY')
    );

ALTER TABLE public.payment_transactions
    ADD COLUMN IF NOT EXISTS billing_period_start TIMESTAMPTZ;

ALTER TABLE public.payment_transactions
    ADD COLUMN IF NOT EXISTS billing_period_end TIMESTAMPTZ;

ALTER TABLE public.payment_transactions
    ADD COLUMN IF NOT EXISTS invoice_short_url TEXT
    CHECK (
        invoice_short_url IS NULL
        OR (
            pg_catalog.char_length(invoice_short_url) <= 512
            AND invoice_short_url ~ '^https://(rzp\.io|api\.razorpay\.com|pages\.razorpay\.com)/'
        )
    );

-- -----------------------------------------------------------------------------
-- 3. NEW TABLE: `public.billing_notifications` (In-App Billing Alerts)
--    Per-owner deduplicated notifications; customers may read & mark read_at ONLY.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.billing_notifications (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    event_key TEXT NOT NULL CHECK (pg_catalog.char_length(event_key) BETWEEN 4 AND 160),
    category TEXT NOT NULL CHECK (
        category IN (
            'ACTIVATED',
            'RENEWAL_SUCCEEDED',
            'RENEWAL_FAILED',
            'HALTED',
            'CANCELLATION_SCHEDULED',
            'CANCELED',
            'DOWNGRADED_TO_FREE',
            'UPGRADED',
            'RECOVERED'
        )
    ),
    severity TEXT NOT NULL CHECK (severity IN ('INFO', 'WARNING', 'ERROR')),
    title TEXT NOT NULL CHECK (pg_catalog.char_length(title) BETWEEN 1 AND 120),
    message TEXT NOT NULL CHECK (pg_catalog.char_length(message) BETWEEN 1 AND 500),
    action_url TEXT CHECK (
        action_url IS NULL
        OR (
            pg_catalog.char_length(action_url) <= 512
            AND (
                action_url LIKE '/cloud/%'
                OR action_url ~ '^https://(rzp\.io|api\.razorpay\.com|pages\.razorpay\.com)/'
            )
        )
    ),
    read_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    CONSTRAINT uq_billing_notifications_owner_event UNIQUE (owner_id, event_key)
);

CREATE INDEX IF NOT EXISTS idx_billing_notifications_owner_created
    ON public.billing_notifications (owner_id, created_at DESC);

-- -----------------------------------------------------------------------------
-- 4. HELPER: SAFE RAZORPAY URL SANITIZER & DEDUPLICATED NOTIFICATION EMITTER
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.sanitize_razorpay_hosted_url(p_url TEXT)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
SET search_path = ''
AS $$
DECLARE
    v_clean TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_url, '')), '');
BEGIN
    IF v_clean IS NULL OR pg_catalog.char_length(v_clean) > 512 THEN
        RETURN NULL;
    END IF;
    IF v_clean ~ '^https://(rzp\.io|api\.razorpay\.com|pages\.razorpay\.com)/' THEN
        RETURN v_clean;
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.emit_billing_notification(
    p_owner_id UUID,
    p_event_key TEXT,
    p_category TEXT,
    p_severity TEXT,
    p_title TEXT,
    p_message TEXT,
    p_action_url TEXT DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_id UUID := NULL;
    v_clean_key TEXT := pg_catalog.left(pg_catalog.btrim(COALESCE(p_event_key, '')), 160);
    v_clean_url TEXT := NULLIF(pg_catalog.btrim(COALESCE(p_action_url, '')), '');
    v_safe_url TEXT := NULL;
BEGIN
    IF p_owner_id IS NULL OR pg_catalog.char_length(v_clean_key) < 4 THEN
        RETURN NULL;
    END IF;

    IF v_clean_url IS NOT NULL AND pg_catalog.char_length(v_clean_url) <= 512 THEN
        IF v_clean_url LIKE '/cloud/%' THEN
            v_safe_url := v_clean_url;
        ELSE
            v_safe_url := public.sanitize_razorpay_hosted_url(v_clean_url);
        END IF;
    END IF;

    INSERT INTO public.billing_notifications (
        owner_id, event_key, category, severity, title, message, action_url
    )
    VALUES (
        p_owner_id,
        v_clean_key,
        p_category,
        p_severity,
        pg_catalog.left(COALESCE(NULLIF(pg_catalog.btrim(p_title), ''), 'Billing Update'), 120),
        pg_catalog.left(COALESCE(NULLIF(pg_catalog.btrim(p_message), ''), 'Your subscription status changed.'), 500),
        v_safe_url
    )
    ON CONFLICT (owner_id, event_key) DO NOTHING
    RETURNING id INTO v_id;

    RETURN v_id;
END;
$$;

-- -----------------------------------------------------------------------------
-- 5. UPGRADE `public.get_effective_entitlements(UUID)` FOR TIME-AWARE LIFECYCLE
--    * Preserves already-paid access on PAST_DUE / CANCELED while period_end > now()
--    * Fails closed to FREE (or PRO for beta) immediately at period_end <= now()
--      for cancel_at_period_end / PAST_DUE / HALTED / CANCELED / EXPIRED
--    * Keeps 24h webhook/reconciliation buffer ONLY on ACTIVE auto-renewing subs
--    * Same exact signature & return shape -> transparent to RLS & atomic_pair_device
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.get_effective_entitlements(
    p_owner_id UUID
)
RETURNS TABLE (
    plan_code TEXT,
    status TEXT,
    beta_grandfathered BOOLEAN,
    max_active_devices INTEGER,
    active_device_count INTEGER,
    telemetry_retention_days INTEGER,
    incident_retention_days INTEGER,
    max_incidents_per_device INTEGER,
    cloud_time_machine_enabled BOOLEAN,
    forensic_pdf_export_enabled BOOLEAN,
    forensic_json_export_enabled BOOLEAN,
    fleet_analytics_enabled BOOLEAN,
    over_device_quota BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_sub_found BOOLEAN := FALSE;
    v_sub_plan_code TEXT := 'FREE';
    v_sub_status TEXT := 'ACTIVE';
    v_sub_beta BOOLEAN := FALSE;
    v_sub_provider TEXT := 'NONE';
    v_sub_period_end TIMESTAMPTZ := NULL;
    v_sub_cancel_end BOOLEAN := FALSE;
    v_sub_prov_status TEXT := 'NONE';
    v_eff_plan_code TEXT := 'FREE';
    v_eff_status TEXT := 'ACTIVE';
    v_eff_beta BOOLEAN := FALSE;
    v_active_devices INTEGER := 0;
    v_max_devices INTEGER := 1;
    v_tel_days INTEGER := 3;
    v_inc_days INTEGER := 14;
    v_max_inc INTEGER := 50;
    v_tm BOOLEAN := FALSE;
    v_pdf BOOLEAN := FALSE;
    v_json BOOLEAN := FALSE;
    v_fleet BOOLEAN := FALSE;
    v_ovr_max_dev INTEGER := NULL;
    v_ovr_tel INTEGER := NULL;
    v_ovr_inc INTEGER := NULL;
    v_ovr_max_inc INTEGER := NULL;
    v_ovr_tm BOOLEAN := NULL;
    v_ovr_pdf BOOLEAN := NULL;
    v_ovr_json BOOLEAN := NULL;
    v_ovr_fleet BOOLEAN := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
BEGIN
    SELECT
        us.plan_code,
        us.status,
        us.beta_grandfathered,
        us.billing_provider,
        us.current_period_end,
        us.cancel_at_period_end,
        us.provider_status
    INTO
        v_sub_plan_code,
        v_sub_status,
        v_sub_beta,
        v_sub_provider,
        v_sub_period_end,
        v_sub_cancel_end,
        v_sub_prov_status
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id;
    v_sub_found := FOUND;

    IF v_sub_found THEN
        v_eff_status := v_sub_status;
        v_eff_beta := COALESCE(v_sub_beta, FALSE) OR (v_sub_status = 'BETA_GRANDFATHERED');

        IF v_sub_status = 'BETA_GRANDFATHERED' THEN
            v_eff_plan_code := CASE WHEN v_sub_plan_code IN ('PRO', 'BUSINESS') THEN v_sub_plan_code ELSE 'PRO' END;
        ELSIF v_sub_status IN ('ACTIVE', 'TRIALING') THEN
            IF v_sub_provider = 'RAZORPAY' AND v_sub_plan_code IN ('PRO', 'BUSINESS') THEN
                IF v_sub_period_end IS NULL THEN
                    -- Paid Razorpay subscription without a valid paid period end fails closed immediately!
                    v_eff_plan_code := CASE WHEN v_eff_beta THEN 'PRO' ELSE 'FREE' END;
                    v_eff_status := CASE WHEN v_eff_beta THEN 'BETA_GRANDFATHERED' ELSE 'EXPIRED' END;
                ELSIF v_sub_period_end <= v_now THEN
                    -- Strict 24h webhook/reconciliation grace applies EXCLUSIVELY to ACTIVE auto-renewing subs
                    -- with provider_status = 'ACTIVE' and cancel_at_period_end = FALSE; zero grace otherwise!
                    IF v_sub_status = 'ACTIVE'
                       AND v_sub_prov_status = 'ACTIVE'
                       AND NOT COALESCE(v_sub_cancel_end, FALSE)
                       AND v_sub_period_end > v_now - INTERVAL '24 hours' THEN
                        v_eff_plan_code := v_sub_plan_code;
                    ELSE
                        v_eff_plan_code := CASE WHEN v_eff_beta THEN 'PRO' ELSE 'FREE' END;
                        v_eff_status := CASE WHEN v_eff_beta THEN 'BETA_GRANDFATHERED' ELSE 'EXPIRED' END;
                    END IF;
                ELSE
                    v_eff_plan_code := v_sub_plan_code;
                END IF;
            ELSE
                v_eff_plan_code := v_sub_plan_code;
            END IF;
        ELSIF v_sub_status IN ('PAST_DUE', 'CANCELED') THEN
            -- Preserve already-paid access until current_period_end; immediately enforce FREE/BETA once expired!
            IF v_sub_period_end IS NOT NULL AND v_sub_period_end > v_now THEN
                v_eff_plan_code := v_sub_plan_code;
            ELSE
                v_eff_plan_code := CASE WHEN v_eff_beta THEN 'PRO' ELSE 'FREE' END;
                IF v_eff_beta THEN
                    v_eff_status := 'BETA_GRANDFATHERED';
                END IF;
            END IF;
        ELSE
            -- EXPIRED or unknown status -> degrade non-destructively to FREE (or complimentary PRO for beta)
            v_eff_plan_code := CASE WHEN v_eff_beta THEN 'PRO' ELSE 'FREE' END;
            IF v_eff_beta THEN
                v_eff_status := 'BETA_GRANDFATHERED';
            END IF;
        END IF;
    END IF;

    SELECT
        sp.max_active_devices,
        sp.telemetry_retention_days,
        sp.incident_retention_days,
        sp.max_incidents_per_device,
        sp.cloud_time_machine_enabled,
        sp.forensic_pdf_export_enabled,
        sp.forensic_json_export_enabled,
        sp.fleet_analytics_enabled
    INTO
        v_max_devices,
        v_tel_days,
        v_inc_days,
        v_max_inc,
        v_tm,
        v_pdf,
        v_json,
        v_fleet
    FROM public.subscription_plans AS sp
    WHERE sp.plan_code = v_eff_plan_code;

    IF NOT FOUND THEN
        SELECT
            sp.max_active_devices,
            sp.telemetry_retention_days,
            sp.incident_retention_days,
            sp.max_incidents_per_device,
            sp.cloud_time_machine_enabled,
            sp.forensic_pdf_export_enabled,
            sp.forensic_json_export_enabled,
            sp.fleet_analytics_enabled
        INTO
            v_max_devices,
            v_tel_days,
            v_inc_days,
            v_max_inc,
            v_tm,
            v_pdf,
            v_json,
            v_fleet
        FROM public.subscription_plans AS sp
        WHERE sp.plan_code = 'FREE';
    END IF;

    SELECT
        ov.max_active_devices,
        ov.telemetry_retention_days,
        ov.incident_retention_days,
        ov.max_incidents_per_device,
        ov.cloud_time_machine_enabled,
        ov.forensic_pdf_export_enabled,
        ov.forensic_json_export_enabled,
        ov.fleet_analytics_enabled
    INTO
        v_ovr_max_dev,
        v_ovr_tel,
        v_ovr_inc,
        v_ovr_max_inc,
        v_ovr_tm,
        v_ovr_pdf,
        v_ovr_json,
        v_ovr_fleet
    FROM public.subscription_entitlement_overrides AS ov
    WHERE ov.owner_id = p_owner_id
      AND (ov.expires_at IS NULL OR ov.expires_at > v_now);

    IF FOUND THEN
        v_max_devices := COALESCE(v_ovr_max_dev, v_max_devices);
        v_tel_days := COALESCE(v_ovr_tel, v_tel_days);
        v_inc_days := COALESCE(v_ovr_inc, v_inc_days);
        v_max_inc := COALESCE(v_ovr_max_inc, v_max_inc);
        v_tm := COALESCE(v_ovr_tm, v_tm);
        v_pdf := COALESCE(v_ovr_pdf, v_pdf);
        v_json := COALESCE(v_ovr_json, v_json);
        v_fleet := COALESCE(v_ovr_fleet, v_fleet);
    END IF;

    SELECT pg_catalog.count(*)::INTEGER
    INTO v_active_devices
    FROM public.devices AS d
    WHERE d.owner_id = p_owner_id
      AND d.status = 'ACTIVE';

    RETURN QUERY SELECT
        v_eff_plan_code,
        v_eff_status,
        v_eff_beta,
        v_max_devices,
        v_active_devices,
        v_tel_days,
        v_inc_days,
        v_max_inc,
        v_tm,
        v_pdf,
        v_json,
        v_fleet,
        (v_active_devices > v_max_devices);
END;
$$;

-- -----------------------------------------------------------------------------
-- 6. UPGRADE `public.set_user_subscription_admin(...)` TO ALLOW `EXPIRED` STATUS
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.set_user_subscription_admin(
    p_owner_id UUID,
    p_plan_code TEXT,
    p_status TEXT DEFAULT 'ACTIVE',
    p_beta_grandfathered BOOLEAN DEFAULT FALSE,
    p_billing_provider TEXT DEFAULT 'NONE',
    p_actor_type TEXT DEFAULT 'ADMIN',
    p_actor_id TEXT DEFAULT 'system',
    p_reason TEXT DEFAULT ''
)
RETURNS TABLE (
    owner_id UUID,
    plan_code TEXT,
    status TEXT,
    updated_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_found BOOLEAN := FALSE;
    v_prev_plan_code TEXT := NULL;
    v_prev_status TEXT := NULL;
    v_now TIMESTAMPTZ := pg_catalog.now();
BEGIN
    IF NOT EXISTS (SELECT 1 FROM auth.users AS u WHERE u.id = p_owner_id) THEN
        RAISE EXCEPTION 'OWNER_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM public.subscription_plans AS sp WHERE sp.plan_code = p_plan_code) THEN
        RAISE EXCEPTION 'INVALID_PLAN_CODE' USING ERRCODE = '22023';
    END IF;

    IF p_status NOT IN ('ACTIVE', 'TRIALING', 'PAST_DUE', 'CANCELED', 'EXPIRED', 'BETA_GRANDFATHERED') THEN
        RAISE EXCEPTION 'INVALID_SUBSCRIPTION_STATUS' USING ERRCODE = '22023';
    END IF;

    IF p_billing_provider NOT IN ('NONE', 'BETA_COMPLIMENTARY', 'MOCK_BETA', 'RAZORPAY', 'STRIPE') THEN
        RAISE EXCEPTION 'INVALID_BILLING_PROVIDER' USING ERRCODE = '22023';
    END IF;

    IF p_actor_type NOT IN ('SYSTEM', 'ADMIN', 'BILLING_WEBHOOK', 'MIGRATION') THEN
        RAISE EXCEPTION 'INVALID_ACTOR_TYPE' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    SELECT us.plan_code, us.status
    INTO v_prev_plan_code, v_prev_status
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id
    FOR UPDATE;
    v_found := FOUND;

    INSERT INTO public.user_subscriptions (
        owner_id, plan_code, status, beta_grandfathered, billing_provider, updated_at
    )
    VALUES (
        p_owner_id, p_plan_code, p_status, p_beta_grandfathered, p_billing_provider, v_now
    )
    ON CONFLICT (owner_id) DO UPDATE SET
        plan_code = EXCLUDED.plan_code,
        status = EXCLUDED.status,
        beta_grandfathered = EXCLUDED.beta_grandfathered,
        billing_provider = EXCLUDED.billing_provider,
        updated_at = v_now;

    INSERT INTO public.subscription_audit_logs (
        owner_id, actor_type, actor_id, action,
        previous_plan_code, new_plan_code, previous_status, new_status, metadata
    )
    VALUES (
        p_owner_id,
        p_actor_type,
        pg_catalog.left(COALESCE(p_actor_id, 'system'), 128),
        CASE WHEN v_found THEN 'SUBSCRIPTION_UPDATED' ELSE 'SUBSCRIPTION_CREATED' END,
        v_prev_plan_code,
        p_plan_code,
        v_prev_status,
        p_status,
        pg_catalog.jsonb_build_object('reason', pg_catalog.left(COALESCE(p_reason, ''), 300))
    );

    RETURN QUERY SELECT p_owner_id, p_plan_code, p_status, v_now;
END;
$$;

-- -----------------------------------------------------------------------------
-- 7. UPGRADE `public.reserve_razorpay_checkout_slot(...)`
--    * Blocks duplicate same-plan subscription while Razorpay `PENDING` retry active
--    * Blocks overlapping `PRO` subscription while `BUSINESS` is still active
--    * Tags `PRO -> BUSINESS` checkouts with `transaction_kind = 'UPGRADE'`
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
    v_env_name TEXT := 'production';
    v_allow_test BOOLEAN := FALSE;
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

    -- Never allow a new upgrade/checkout to overwrite an uncanceled superseded subscription ID!
    IF v_sub_found AND v_sub_superseded_status IN ('PENDING', 'RETRY_PENDING') THEN
        RAISE EXCEPTION 'SUPERSEDED_CANCEL_PENDING' USING ERRCODE = '40001';
    END IF;

    -- Preserve complimentary Closed Beta PRO access
    IF v_sub_found AND (COALESCE(v_sub_beta, FALSE) OR v_sub_status = 'BETA_GRANDFATHERED') AND p_plan_code = 'PRO' THEN
        RAISE EXCEPTION 'BETA_ALREADY_HAS_COMPLIMENTARY_PRO' USING ERRCODE = '42501';
    END IF;

    -- Prevent duplicate active subscription for the same plan while paid period is still active
    IF v_sub_found
       AND v_sub_plan_code = p_plan_code
       AND v_sub_status = 'ACTIVE'
       AND (
           (v_sub_provider <> 'RAZORPAY' AND (v_sub_period_end IS NULL OR v_sub_period_end > v_now))
           OR (v_sub_provider = 'RAZORPAY' AND v_sub_period_end IS NOT NULL AND v_sub_period_end > v_now)
       ) THEN
        RAISE EXCEPTION 'PLAN_ALREADY_ACTIVE' USING ERRCODE = '42501';
    END IF;

    -- Prevent duplicate overlapping subscription while Razorpay automatic renewal retry is PENDING!
    IF v_sub_found
       AND v_sub_plan_code = p_plan_code
       AND v_sub_status = 'PAST_DUE'
       AND v_sub_prov_status = 'PENDING' THEN
        RAISE EXCEPTION 'RENEWAL_RETRY_IN_PROGRESS' USING ERRCODE = '42501';
    END IF;

    -- Prevent creating overlapping PRO subscription while BUSINESS is active (use end-of-cycle cancel first)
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

    -- Classify checkout transaction kind accurately
    IF v_sub_found AND v_sub_plan_code = 'PRO' AND p_plan_code = 'BUSINESS' AND v_sub_status IN ('ACTIVE', 'PAST_DUE', 'BETA_GRANDFATHERED') THEN
        v_tx_kind := 'UPGRADE';
    ELSIF v_sub_found AND v_sub_plan_code = p_plan_code AND v_sub_status = 'PAST_DUE' AND v_sub_prov_status = 'HALTED' THEN
        v_tx_kind := 'RETRY_RECOVERY';
    ELSE
        v_tx_kind := 'INITIAL';
    END IF;

    -- Expire stale abandoned PENDING (>2m) or CREATED (>15m) reservations across ALL plans for this owner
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

    -- Serialize cross-plan concurrent checkout initialization across tabs:
    -- block if ANY plan currently has an in-flight PENDING reservation for this owner!
    IF EXISTS (
        SELECT 1
        FROM public.payment_transactions AS pt
        WHERE pt.owner_id = p_owner_id
          AND pt.status = 'PENDING'
    ) THEN
        RAISE EXCEPTION 'CHECKOUT_ALREADY_IN_PROGRESS' USING ERRCODE = '40001';
    END IF;

    -- Close any uncompleted CREATED reservation for a DIFFERENT plan so at most one plan checkout is open
    UPDATE public.payment_transactions AS pt
    SET status = 'CANCELED',
        failure_code = 'CHECKOUT_SUPERSEDED',
        failure_reason = 'Superseded by a newer checkout attempt for another plan.',
        updated_at = v_now
    WHERE pt.owner_id = p_owner_id
      AND pt.plan_code <> p_plan_code
      AND pt.status = 'CREATED';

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
        TRUE,
        v_tx_kind,
        v_clean_plan_id,
        v_plan_price,
        'INR',
        'PENDING',
        FALSE,
        FALSE,
        pg_catalog.jsonb_build_object(
            'environment', v_env_name,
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
-- 8. LIFECYCLE VERIFIED CHARGE RPC: `public.apply_razorpay_verified_charge_v2`
--    Handles INITIAL activation, automatic RENEWAL, failed-renewal RETRY_RECOVERY,
--    and PRO -> BUSINESS UPGRADE (returning `superseded_subscription_id` atomically
--    so Edge Functions cancel the old PRO subscription immediately after capture!).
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
    v_env_name TEXT := 'production';
    v_allow_test BOOLEAN := FALSE;
    v_plan_price INTEGER := NULL;
    v_plan_rzp_id TEXT := NULL;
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
    v_tx_id UUID := NULL;
    v_tx_owner UUID := NULL;
    v_tx_sub TEXT := NULL;
    v_tx_status TEXT := NULL;
    v_tx_kind TEXT := 'INITIAL';
    v_inv_tx_id UUID := NULL;
    v_inv_owner UUID := NULL;
    v_inv_pay TEXT := NULL;
    v_inv_kind TEXT := 'INITIAL';
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_eff_event_at TIMESTAMPTZ := COALESCE(p_event_created_at, v_now);
    v_period_start TIMESTAMPTZ := COALESCE(p_current_period_start, v_now);
    v_period_end TIMESTAMPTZ := COALESCE(p_current_period_end, v_now + INTERVAL '30 days');
    v_eff_period_end TIMESTAMPTZ := NULL;
    v_next_billing TIMESTAMPTZ := NULL;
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

    IF p_amount_minor IS NULL OR p_amount_minor <> v_plan_price THEN
        RAISE EXCEPTION 'EXACT_AMOUNT_MISMATCH' USING ERRCODE = '22023';
    END IF;

    IF v_plan_rzp_id IS NOT NULL AND pg_catalog.btrim(v_plan_rzp_id) <> '' AND pg_catalog.btrim(v_plan_rzp_id) <> v_clean_plan_id THEN
        RAISE EXCEPTION 'PROVIDER_PLAN_MISMATCH' USING ERRCODE = '42501';
    END IF;

    -- Serialize payment + subscription updates per owner
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102));

    -- Lock current subscription state first so we can classify transaction_kind & detect superseded subs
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

    -- 2. Strict payment replay / idempotency check
    SELECT pt.id, pt.owner_id, pt.provider_subscription_id, pt.status, pt.transaction_kind
    INTO v_tx_id, v_tx_owner, v_tx_sub, v_tx_status, v_tx_kind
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
                COALESCE(v_prev_plan_code, p_plan_code),
                COALESCE(v_prev_status, 'ACTIVE'),
                'CAPTURED'::TEXT,
                TRUE,
                COALESCE(v_tx_kind, 'INITIAL'),
                CASE WHEN v_prev_superseded_status IN ('PENDING', 'RETRY_PENDING') THEN v_prev_superseded ELSE NULL END,
                COALESCE(v_prev_renewal_count, 0);
            RETURN;
        END IF;
    END IF;

    -- 3. Strict captured-invoice replay / idempotency check
    SELECT pt.id, pt.owner_id, pt.provider_payment_id, pt.transaction_kind
    INTO v_inv_tx_id, v_inv_owner, v_inv_pay, v_inv_kind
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
            COALESCE(v_prev_plan_code, p_plan_code),
            COALESCE(v_prev_status, 'ACTIVE'),
            'CAPTURED'::TEXT,
            TRUE,
            COALESCE(v_inv_kind, 'INITIAL'),
            CASE WHEN v_prev_superseded_status IN ('PENDING', 'RETRY_PENDING') THEN v_prev_superseded ELSE NULL END,
            COALESCE(v_prev_renewal_count, 0);
        RETURN;
    END IF;

    -- 4. Determine lifecycle transaction kind (INITIAL / RENEWAL / RETRY_RECOVERY / UPGRADE)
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

    -- 5. Bind to existing CREATED checkout row for this owner + subscription + plan, or insert renewal/captured row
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
        SET transaction_kind = v_tx_kind,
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
            TRUE,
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

    -- 6. Guard against late/superseded subscription charges downgrading a newer active plan!
    IF v_prev_found
       AND v_prev_superseded IS NOT NULL
       AND v_clean_sub = v_prev_superseded
       AND v_prev_ext_sub IS NOT NULL
       AND v_prev_ext_sub <> v_clean_sub THEN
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
                'provider_invoice_id', v_clean_inv
            )
        );

        PERFORM public.emit_billing_notification(
            p_owner_id,
            'superseded_late:' || v_clean_pay,
            'UPGRADED',
            'WARNING',
            'LATE CHARGE ON REPLACED SUBSCRIPTION DETECTED',
            'Your ' || COALESCE(v_prev_plan_code, 'current') || ' plan remains active. We flagged your previous subscription for immediate cancellation cleanup.',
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

    -- 6B. Guard against concurrent overlapping subscriptions (e.g. two browser tabs finishing
    --     BUSINESS then stray PRO, or two duplicate same-plan subscriptions): NEVER silently
    --     downgrade active BUSINESS or allow two concurrent active subscriptions — keep current
    --     active plan and return the stray `v_clean_sub` for immediate Razorpay cancellation!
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
                'provider_invoice_id', v_clean_inv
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

    -- 7. Guard out-of-order stale events older than `last_billing_event_at` OR an older billing period
    --    for the same subscription (prevents delayed webhooks from regressing current_period_start/end
    --    or clearing cancel_at_period_end or double-incrementing renewal_count!)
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
        TRUE,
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
        is_test_subscription = TRUE,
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
            'test_mode', TRUE,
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

-- Keep Phase 6B `verify_and_activate_razorpay_payment` 100% backward-compatible by delegating to v2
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
    v_next_billing TIMESTAMPTZ := NULL;
    v_prov_status TEXT := 'ACTIVE';
    v_inv_url TEXT := NULL;
BEGIN
    IF p_metadata IS NOT NULL THEN
        IF NULLIF(pg_catalog.btrim(COALESCE(p_metadata->>'next_billing_at', '')), '') IS NOT NULL THEN
            BEGIN
                v_next_billing := (p_metadata->>'next_billing_at')::TIMESTAMPTZ;
            EXCEPTION WHEN OTHERS THEN
                v_next_billing := NULL;
            END;
        END IF;
        v_prov_status := COALESCE(NULLIF(pg_catalog.btrim(COALESCE(p_metadata->>'provider_status', '')), ''), 'ACTIVE');
        v_inv_url := NULLIF(pg_catalog.btrim(COALESCE(p_metadata->>'invoice_short_url', '')), '');
    END IF;

    RETURN QUERY
    SELECT
        r.transaction_id,
        r.owner_id,
        r.plan_code,
        r.subscription_status,
        r.payment_status,
        r.already_processed
    FROM public.apply_razorpay_verified_charge_v2(
        p_owner_id,
        p_plan_code,
        p_provider_plan_id,
        p_provider_subscription_id,
        p_provider_invoice_id,
        p_provider_payment_id,
        p_amount_minor,
        p_currency_code,
        p_signature_verified,
        p_provider_status_verified,
        p_current_period_start,
        p_current_period_end,
        v_next_billing,
        v_prov_status,
        v_inv_url,
        p_event_created_at,
        p_actor_type,
        p_actor_id,
        p_metadata
    ) AS r;
END;
$$;

-- -----------------------------------------------------------------------------
-- 9. AUTOMATIC NON-DESTRUCTIVE OVERDUE DOWNGRADE RPC: `expire_overdue_subscriptions`
--    Transitions expired paid subscriptions cleanly to `FREE / EXPIRED`
--    (or restores `PRO / BETA_GRANDFATHERED` for beta accounts).
--    ZERO deletion of customer devices, credentials, telemetry, or incidents!
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.expire_overdue_subscriptions(
    p_owner_id UUID DEFAULT NULL
)
RETURNS TABLE (
    owner_id UUID,
    previous_plan_code TEXT,
    new_plan_code TEXT,
    new_status TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_target_owner UUID;
    v_prev_plan TEXT;
    v_prev_status TEXT;
    v_prev_beta BOOLEAN;
    v_prev_ext_sub TEXT;
    v_prev_end TIMESTAMPTZ;
    v_prev_prov_status TEXT;
    v_prev_cancel_end BOOLEAN;
    v_new_plan TEXT;
    v_new_status TEXT;
    v_new_provider TEXT;
    v_audit_action TEXT;
    v_event_key TEXT;
BEGIN
    FOR v_target_owner IN
        SELECT us.owner_id
        FROM public.user_subscriptions AS us
        WHERE (p_owner_id IS NULL OR us.owner_id = p_owner_id)
          AND us.billing_provider = 'RAZORPAY'
          AND us.plan_code IN ('PRO', 'BUSINESS')
          AND (
              us.current_period_end IS NULL
              OR (
                  us.current_period_end <= v_now
                  AND (
                      COALESCE(us.cancel_at_period_end, FALSE)
                      OR us.status <> 'ACTIVE'
                      OR us.provider_status <> 'ACTIVE'
                      OR us.current_period_end <= v_now - INTERVAL '24 hours'
                  )
              )
          )
    LOOP
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_target_owner::text, 6102));

        SELECT
            us.plan_code,
            us.status,
            us.beta_grandfathered,
            us.external_subscription_id,
            us.current_period_end,
            us.provider_status,
            us.cancel_at_period_end
        INTO
            v_prev_plan,
            v_prev_status,
            v_prev_beta,
            v_prev_ext_sub,
            v_prev_end,
            v_prev_prov_status,
            v_prev_cancel_end
        FROM public.user_subscriptions AS us
        WHERE us.owner_id = v_target_owner
        FOR UPDATE;

        IF NOT FOUND OR (v_prev_end IS NOT NULL AND v_prev_end > v_now) THEN
            CONTINUE;
        END IF;

        IF v_prev_end IS NOT NULL AND NOT (
            COALESCE(v_prev_cancel_end, FALSE)
            OR v_prev_status <> 'ACTIVE'
            OR v_prev_prov_status <> 'ACTIVE'
            OR v_prev_end <= v_now - INTERVAL '24 hours'
        ) THEN
            CONTINUE;
        END IF;

        IF COALESCE(v_prev_beta, FALSE) THEN
            v_new_plan := 'PRO';
            v_new_status := 'BETA_GRANDFATHERED';
            v_new_provider := 'BETA_COMPLIMENTARY';
            v_audit_action := 'SUBSCRIPTION_EXPIRED_BETA_RESTORED';
        ELSE
            v_new_plan := 'FREE';
            v_new_status := 'EXPIRED';
            v_new_provider := 'NONE';
            v_audit_action := 'SUBSCRIPTION_EXPIRED_DOWNGRADED_TO_FREE';
        END IF;

        UPDATE public.user_subscriptions AS us
        SET plan_code = v_new_plan,
            status = v_new_status,
            billing_provider = v_new_provider,
            external_subscription_id = NULL,
            provider_status = CASE
                WHEN v_prev_prov_status IN ('HALTED', 'CANCELLED', 'COMPLETED', 'EXPIRED') THEN v_prev_prov_status
                ELSE 'EXPIRED'
            END,
            next_billing_at = NULL,
            payment_retry_url = NULL,
            cancel_at_period_end = FALSE,
            downgrade_target_plan_code = NULL,
            is_test_subscription = FALSE,
            updated_at = v_now
        WHERE us.owner_id = v_target_owner;

        INSERT INTO public.subscription_audit_logs (
            owner_id, actor_type, actor_id, action,
            previous_plan_code, new_plan_code, previous_status, new_status, metadata
        )
        VALUES (
            v_target_owner,
            'SYSTEM',
            'expire_overdue_subscriptions',
            v_audit_action,
            v_prev_plan,
            v_new_plan,
            v_prev_status,
            v_new_status,
            pg_catalog.jsonb_build_object(
                'expired_subscription_id', v_prev_ext_sub,
                'expired_at', v_prev_end,
                'prior_provider_status', v_prev_prov_status,
                'data_preserved', TRUE
            )
        );

        v_event_key := 'expired:' || COALESCE(v_prev_ext_sub, v_target_owner::text) || ':' || pg_catalog.to_char(COALESCE(v_prev_end, v_now) AT TIME ZONE 'UTC', 'YYYYMMDDHH24');
        PERFORM public.emit_billing_notification(
            v_target_owner,
            v_event_key,
            'DOWNGRADED_TO_FREE',
            'WARNING',
            CASE
                WHEN COALESCE(v_prev_beta, FALSE) THEN 'PAID UPGRADE ENDED — COMPLIMENTARY BETA PRO RESTORED'
                ELSE 'SUBSCRIPTION EXPIRED — DOWNGRADED TO FREE PLAN'
            END,
            CASE
                WHEN COALESCE(v_prev_beta, FALSE) THEN 'Your paid upgrade billing period ended. Complimentary Closed Beta PRO access has been restored with zero data loss.'
                ELSE 'Your paid billing period ended and your account transitioned to FREE (1 active device, 3-day telemetry window). All existing devices, telemetry, and incidents are preserved safely.'
            END,
            '/cloud/billing'
        );

        RETURN QUERY SELECT v_target_owner, v_prev_plan, v_new_plan, v_new_status;
    END LOOP;
END;
$$;

-- -----------------------------------------------------------------------------
-- 9B. NON-DESTRUCTIVE TELEMETRY INGESTION ENTITLEMENT & EXPIRY CHECK RPC
--     Called by `ingest-telemetry` on agent heartbeats (even WITHOUT customer login!):
--     1. Persists overdue subscription expiry via `expire_overdue_subscriptions(p_owner_id)`.
--     2. Resolves live effective entitlements (`get_effective_entitlements`).
--     3. Allows the owner's earliest `max_active_devices` ACTIVE devices to ingest
--        while non-destructively pausing excess devices (HTTP 402) until revoked or upgraded!
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.check_device_ingest_entitlement(
    p_owner_id UUID,
    p_device_id UUID
)
RETURNS TABLE (
    allowed BOOLEAN,
    error_code TEXT,
    plan_code TEXT,
    status TEXT,
    max_active_devices INTEGER,
    active_device_count INTEGER,
    device_rank INTEGER
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
#variable_conflict use_column
DECLARE
    v_eff_plan TEXT := 'FREE';
    v_eff_status TEXT := 'ACTIVE';
    v_max_devices INTEGER := 1;
    v_active_devices INTEGER := 0;
    v_rank INTEGER := 0;
BEGIN
    -- Automatically finalize any overdue paid subscription even with zero customer logins!
    PERFORM 1 FROM public.expire_overdue_subscriptions(p_owner_id);

    SELECT
        e.plan_code,
        e.status,
        e.max_active_devices,
        e.active_device_count
    INTO
        v_eff_plan,
        v_eff_status,
        v_max_devices,
        v_active_devices
    FROM public.get_effective_entitlements(p_owner_id) AS e;

    IF NOT FOUND OR v_max_devices IS NULL THEN
        RETURN QUERY SELECT FALSE, 'ENTITLEMENT_LOOKUP_FAILED'::TEXT, 'FREE'::TEXT, 'EXPIRED'::TEXT, 1, 0, 0;
        RETURN;
    END IF;

    SELECT ranked.rn::INTEGER
    INTO v_rank
    FROM (
        SELECT
            d.id,
            pg_catalog.row_number() OVER (ORDER BY d.created_at ASC, d.id ASC) AS rn
        FROM public.devices AS d
        WHERE d.owner_id = p_owner_id
          AND d.status = 'ACTIVE'
    ) AS ranked
    WHERE ranked.id = p_device_id;

    IF NOT FOUND OR v_rank IS NULL OR v_rank <= 0 THEN
        RETURN QUERY SELECT FALSE, 'DEVICE_NOT_ACTIVE'::TEXT, v_eff_plan, v_eff_status, v_max_devices, v_active_devices, 0;
        RETURN;
    END IF;

    IF v_rank > v_max_devices THEN
        RETURN QUERY SELECT FALSE, 'PLAN_DEVICE_QUOTA_EXCEEDED'::TEXT, v_eff_plan, v_eff_status, v_max_devices, v_active_devices, v_rank;
        RETURN;
    END IF;

    RETURN QUERY SELECT TRUE, ''::TEXT, v_eff_plan, v_eff_status, v_max_devices, v_active_devices, v_rank;
END;
$$;

-- -----------------------------------------------------------------------------
-- 10. END-OF-PERIOD CANCELLATION RPC: `schedule_razorpay_subscription_cancellation`
--     Persists confirmed cancellation without prematurely cutting off paid time.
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
    v_env_name TEXT := 'production';
    v_allow_test BOOLEAN := FALSE;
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
BEGIN
    SELECT brc.environment_name, brc.allow_test_mode_activation
    INTO v_env_name, v_allow_test
    FROM public.billing_runtime_config AS brc
    WHERE brc.id = TRUE;

    IF NOT FOUND OR NOT COALESCE(v_allow_test, FALSE) OR v_env_name = 'production' THEN
        RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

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
            'downgrade_target_plan_code', v_target_plan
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

    -- If paid period already ended (e.g., canceling an overdue PAST_DUE/HALTED sub), finalize downgrade immediately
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
-- 11. RECORD SUPERSEDED SUBSCRIPTION CANCELLATION RESULT (ZERO DOUBLE-CHARGE!)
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
    v_env_name TEXT := 'production';
    v_allow_test BOOLEAN := FALSE;
    v_now TIMESTAMPTZ := pg_catalog.now();
    v_cur_sup TEXT := NULL;
    v_cur_st TEXT := 'NONE';
    v_cur_plan TEXT := NULL;
    v_cur_status TEXT := NULL;
    v_clean_sub TEXT := pg_catalog.btrim(COALESCE(p_superseded_subscription_id, ''));
    v_next_st TEXT := CASE WHEN COALESCE(p_canceled, FALSE) THEN 'CANCELED' ELSE 'RETRY_PENDING' END;
BEGIN
    SELECT brc.environment_name, brc.allow_test_mode_activation
    INTO v_env_name, v_allow_test
    FROM public.billing_runtime_config AS brc
    WHERE brc.id = TRUE;

    IF NOT FOUND OR NOT COALESCE(v_allow_test, FALSE) OR v_env_name = 'production' THEN
        RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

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
                'note', pg_catalog.left(COALESCE(p_note, 'Transient Razorpay error; queued for automatic retry'), 240)
            )
        );
    END IF;

    RETURN QUERY SELECT p_owner_id, v_clean_sub, v_next_st;
END;
$$;

-- -----------------------------------------------------------------------------
-- 12. MISSED-WEBHOOK RECONCILIATION SNAPSHOT RPC: `sync_razorpay_subscription_snapshot`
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
    v_env_name TEXT := 'production';
    v_allow_test BOOLEAN := FALSE;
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
    SELECT brc.environment_name, brc.allow_test_mode_activation
    INTO v_env_name, v_allow_test
    FROM public.billing_runtime_config AS brc
    WHERE brc.id = TRUE;

    IF NOT FOUND OR NOT COALESCE(v_allow_test, FALSE) OR v_env_name = 'production' THEN
        RAISE EXCEPTION 'TEST_PAYMENTS_BLOCKED_IN_PRODUCTION' USING ERRCODE = '42501';
    END IF;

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

    -- CRITICAL SECURITY INVARIANT: `sync_razorpay_subscription_snapshot` NEVER extends
    -- `current_period_end` forward! Only `apply_razorpay_verified_charge_v2` (with verified
    -- captured payment + paid invoice + exact INR amount) may extend paid access windows!
    v_new_end := v_sub_end;

    IF v_clean_prov IN ('PENDING', 'HALTED') THEN
        v_new_status := 'PAST_DUE';
        v_new_next := CASE WHEN v_clean_prov = 'PENDING' THEN p_next_billing_at ELSE NULL END;
    ELSIF v_clean_prov IN ('CANCELLED', 'COMPLETED', 'EXPIRED') THEN
        v_new_status := 'CANCELED';
        v_new_next := NULL;
        v_sub_cancel := TRUE;
    ELSE
        -- Never blindly elevate a PAST_DUE/CANCELED sub to ACTIVE without verified captured payment!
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

    -- Automatically finalize downgrade if reconciled state is already past paid period end
    PERFORM 1 FROM public.expire_overdue_subscriptions(p_owner_id);

    RETURN QUERY
    SELECT us.owner_id, us.plan_code, us.status, us.provider_status, us.current_period_end, us.next_billing_at, v_now
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id;
END;
$$;

-- -----------------------------------------------------------------------------
-- 13. HARDENED `public.record_razorpay_payment_failure(...)` (EXACT 12-ARG SIG!)
--     Closes the 3-way concurrent race where a standalone `payment.failed`
--     without `subscription_id` arrives concurrently with `subscription.pending`
--     without `payment_id` by binding onto the unique open `(owner_id, plan_code)`
--     CREATED/PENDING slot or recent unlinked FAILED attempt.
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

    -- 1. Deduplicate by exact provider_payment_id first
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
                RETURN QUERY SELECT v_tx_id, p_owner_id, 'CAPTURED'::TEXT;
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

                RETURN QUERY SELECT v_tx_id, p_owner_id, 'FAILED'::TEXT;
                RETURN;
            END IF;
        END IF;
    END IF;

    -- 2. Bind to open CREATED/PENDING checkout row (exact subscription_id first, or unique owner+plan slot when sub_id omitted)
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
    ELSIF v_tx_id IS NULL AND v_clean_sub IS NULL AND v_clean_pay IS NOT NULL THEN
        SELECT pt.id INTO v_tx_id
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

    -- 3. Reconcile concurrent browser/webhook failure callbacks where one omitted payment_id or subscription_id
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
        -- Standalone `payment.failed` without subscription_id arriving after `subscription.pending` already marked FAILED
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

-- -----------------------------------------------------------------------------
-- 14. UPGRADE `public.process_razorpay_webhook_event(...)` (EXACT 18-ARG SIG!)
--     * Full lifecycle routing: subscription.charged, payment.captured, invoice.paid,
--       payment.failed, invoice.payment_failed, subscription.pending, subscription.halted,
--       subscription.cancelled, subscription.completed, subscription.updated.
--     * Preserves already-paid access until current_period_end on pending/halted/cancelled.
--     * Ignores late events from superseded subscriptions.
--     * Emits deduplicated in-app billing notifications.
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

    -- Extract optional lifecycle metadata safely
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
        UPDATE public.billing_webhook_events AS bwe
        SET processing_status = 'RECEIVED',
            processing_note = 'Retrying previously failed webhook delivery'
        WHERE bwe.id = v_event_uuid;
    END IF;

    -- 3. Authoritative server-side owner & plan resolution (server DB binding takes precedence)
    IF v_clean_sub IS NULL AND v_clean_pay IS NOT NULL THEN
        SELECT pt.owner_id, pt.plan_code, pt.provider_subscription_id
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
    SET owner_id = v_owner,
        provider_subscription_id = COALESCE(bwe.provider_subscription_id, v_clean_sub)
    WHERE bwe.id = v_event_uuid;

    -- 4. Route verified webhook event types strictly
    --    CRITICAL: `subscription.authenticated` and `subscription.activated` NEVER activate paid access!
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
                COALESCE(p_metadata, '{}'::jsonb) || pg_catalog.jsonb_build_object('webhook_event', v_clean_event_type)
            );
            v_note := 'Verified captured payment & paid invoice confirmed; subscription activated or renewed via webhook';
        ELSE
            v_status := 'IGNORED';
            v_note := 'Charge event lacked verified captured payment, paid invoice, or matching plan; activation withheld';
        END IF;

    ELSIF v_clean_event_type IN ('payment.failed', 'invoice.payment_failed', 'subscription.halted', 'subscription.pending') THEN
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

        IF v_sub_found AND v_sub_last_ev IS NOT NULL AND p_event_created_at IS NOT NULL AND p_event_created_at < v_sub_last_ev THEN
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
            -- Failed upgrade checkout (e.g. BUSINESS while PRO is active) or superseded sub: preserve active plan!
            IF v_clean_sub IS NOT NULL AND v_clean_sub <> COALESCE(v_sub_superseded, '') THEN
                PERFORM public.emit_billing_notification(
                    v_owner,
                    'upgrade_fail:' || COALESCE(v_clean_pay, v_clean_sub),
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

        IF v_sub_found AND v_sub_last_ev IS NOT NULL AND p_event_created_at IS NOT NULL AND p_event_created_at < v_sub_last_ev THEN
            v_status := 'IGNORED';
            v_note := 'Out-of-order stale cancellation ignored; newer subscription state preserved';
        ELSIF v_sub_found AND v_clean_sub IS NOT NULL AND v_sub_superseded = v_clean_sub AND COALESCE(v_sub_ext_id, '') <> v_clean_sub THEN
            -- Confirmation webhook for our own automated cancellation of an old superseded PRO subscription!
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
                -- Paid period still active: preserve paid access until current_period_end!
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
        ELSE
            v_status := 'IGNORED';
            v_note := 'Cancellation did not match active subscription';
        END IF;

    ELSIF v_clean_event_type = 'subscription.updated' THEN
        -- Schedule/metadata sync ONLY: never elevates plan without verified captured payment + paid invoice!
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
