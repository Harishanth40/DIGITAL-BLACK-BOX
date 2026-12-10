-- =============================================================================
-- DIGITAL BLACK BOX — PHASE 6A SUBSCRIPTION & ENTITLEMENT SCHEMA MIGRATION
-- Target: Supabase PostgreSQL 15+ (single-transaction safe; preserves existing
-- Phase 2-5 tables, accounts, devices, telemetry, and incident records).
-- DO NOT EXECUTE AGAINST LIVE SUPABASE WITHOUT EXPLICIT OPERATOR APPROVAL.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. SUBSCRIPTION_PLANS (Configurable Plan Catalog — Read-Only for Customers)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.subscription_plans (
    plan_code TEXT PRIMARY KEY CHECK (plan_code IN ('FREE', 'PRO', 'BUSINESS')),
    display_name TEXT NOT NULL CHECK (pg_catalog.char_length(display_name) BETWEEN 1 AND 64),
    tagline TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(tagline) <= 240),
    currency_code TEXT NOT NULL DEFAULT 'INR' CHECK (pg_catalog.char_length(currency_code) = 3),
    price_monthly_minor INTEGER NOT NULL DEFAULT 0 CHECK (price_monthly_minor >= 0),
    max_active_devices INTEGER NOT NULL CHECK (max_active_devices BETWEEN 1 AND 1000),
    telemetry_retention_days INTEGER NOT NULL CHECK (telemetry_retention_days BETWEEN 1 AND 90),
    incident_retention_days INTEGER NOT NULL CHECK (incident_retention_days BETWEEN 7 AND 365),
    max_incidents_per_device INTEGER NOT NULL CHECK (max_incidents_per_device BETWEEN 20 AND 1000),
    cloud_time_machine_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    forensic_pdf_export_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    forensic_json_export_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    fleet_analytics_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    is_publicly_selectable BOOLEAN NOT NULL DEFAULT FALSE,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
);

DROP TRIGGER IF EXISTS trg_subscription_plans_updated_at ON public.subscription_plans;
CREATE TRIGGER trg_subscription_plans_updated_at
    BEFORE UPDATE ON public.subscription_plans
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();

-- Seed default configurable INR plans idempotently (paid plans marked coming soon during beta)
INSERT INTO public.subscription_plans (
    plan_code, display_name, tagline, currency_code, price_monthly_minor,
    max_active_devices, telemetry_retention_days, incident_retention_days, max_incidents_per_device,
    cloud_time_machine_enabled, forensic_pdf_export_enabled, forensic_json_export_enabled,
    fleet_analytics_enabled, is_active, is_publicly_selectable, sort_order
)
VALUES
    (
        'FREE', 'Free',
        'Single-workstation reliability monitoring and incident summaries.',
        'INR', 0,
        1, 3, 14, 50,
        FALSE, FALSE, FALSE, FALSE,
        TRUE, TRUE, 1
    ),
    (
        'PRO', 'Pro',
        'Multi-device forensic reconstruction and exportable evidence reports.',
        'INR', 29900,
        5, 14, 90, 250,
        TRUE, TRUE, TRUE, FALSE,
        TRUE, FALSE, 2
    ),
    (
        'BUSINESS', 'Business',
        'Extended retention, fleet analytics, and full forensic tooling for teams.',
        'INR', 99900,
        20, 30, 180, 500,
        TRUE, TRUE, TRUE, TRUE,
        TRUE, FALSE, 3
    )
ON CONFLICT (plan_code) DO NOTHING;

-- -----------------------------------------------------------------------------
-- 2. USER_SUBSCRIPTIONS (1:1 per customer account; server-managed writes ONLY)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.user_subscriptions (
    owner_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    plan_code TEXT NOT NULL DEFAULT 'FREE' REFERENCES public.subscription_plans(plan_code),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (
        status IN ('ACTIVE', 'TRIALING', 'PAST_DUE', 'CANCELED', 'BETA_GRANDFATHERED')
    ),
    beta_grandfathered BOOLEAN NOT NULL DEFAULT FALSE,
    billing_provider TEXT NOT NULL DEFAULT 'NONE' CHECK (
        billing_provider IN ('NONE', 'BETA_COMPLIMENTARY', 'MOCK_BETA', 'RAZORPAY', 'STRIPE')
    ),
    external_customer_id TEXT CHECK (external_customer_id IS NULL OR pg_catalog.char_length(external_customer_id) <= 128),
    external_subscription_id TEXT CHECK (external_subscription_id IS NULL OR pg_catalog.char_length(external_subscription_id) <= 128),
    current_period_start TIMESTAMPTZ,
    current_period_end TIMESTAMPTZ,
    cancel_at_period_end BOOLEAN NOT NULL DEFAULT FALSE,
    downgrade_target_plan_code TEXT REFERENCES public.subscription_plans(plan_code),
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
);

CREATE INDEX IF NOT EXISTS idx_user_subscriptions_plan_status
    ON public.user_subscriptions (plan_code, status);

DROP TRIGGER IF EXISTS trg_user_subscriptions_updated_at ON public.user_subscriptions;
CREATE TRIGGER trg_user_subscriptions_updated_at
    BEFORE UPDATE ON public.user_subscriptions
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();

-- -----------------------------------------------------------------------------
-- 3. SUBSCRIPTION_ENTITLEMENT_OVERRIDES (Optional server-only per-tenant overrides)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.subscription_entitlement_overrides (
    owner_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    max_active_devices INTEGER CHECK (max_active_devices IS NULL OR max_active_devices BETWEEN 1 AND 1000),
    telemetry_retention_days INTEGER CHECK (telemetry_retention_days IS NULL OR telemetry_retention_days BETWEEN 1 AND 90),
    incident_retention_days INTEGER CHECK (incident_retention_days IS NULL OR incident_retention_days BETWEEN 7 AND 365),
    max_incidents_per_device INTEGER CHECK (max_incidents_per_device IS NULL OR max_incidents_per_device BETWEEN 20 AND 1000),
    cloud_time_machine_enabled BOOLEAN,
    forensic_pdf_export_enabled BOOLEAN,
    forensic_json_export_enabled BOOLEAN,
    fleet_analytics_enabled BOOLEAN,
    reason TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(reason) <= 300),
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
);

DROP TRIGGER IF EXISTS trg_subscription_overrides_updated_at ON public.subscription_entitlement_overrides;
CREATE TRIGGER trg_subscription_overrides_updated_at
    BEFORE UPDATE ON public.subscription_entitlement_overrides
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();

-- -----------------------------------------------------------------------------
-- 4. SUBSCRIPTION_AUDIT_LOGS (Immutable append-only history; never updateable)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.subscription_audit_logs (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('SYSTEM', 'ADMIN', 'BILLING_WEBHOOK', 'MIGRATION')),
    actor_id TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(actor_id) <= 128),
    action TEXT NOT NULL CHECK (pg_catalog.char_length(action) BETWEEN 1 AND 80),
    previous_plan_code TEXT REFERENCES public.subscription_plans(plan_code),
    new_plan_code TEXT REFERENCES public.subscription_plans(plan_code),
    previous_status TEXT,
    new_status TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
);

CREATE INDEX IF NOT EXISTS idx_subscription_audit_owner_created
    ON public.subscription_audit_logs (owner_id, created_at DESC);

CREATE OR REPLACE FUNCTION public.prevent_subscription_audit_update()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION 'Subscription audit logs are immutable and cannot be modified.'
        USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_subscription_audit_immutable ON public.subscription_audit_logs;
CREATE TRIGGER trg_subscription_audit_immutable
    BEFORE UPDATE ON public.subscription_audit_logs
    FOR EACH ROW EXECUTE FUNCTION public.prevent_subscription_audit_update();

-- -----------------------------------------------------------------------------
-- 5. SAFE BACKFILL FOR EXISTING CLOSED BETA ACCOUNTS (Preserves Beta Access!)
-- Existing accounts receive BETA_GRANDFATHERED PRO access; zero data deleted.
-- -----------------------------------------------------------------------------
INSERT INTO public.user_subscriptions (
    owner_id, plan_code, status, beta_grandfathered, billing_provider
)
SELECT
    p.id,
    'PRO',
    'BETA_GRANDFATHERED',
    TRUE,
    'BETA_COMPLIMENTARY'
FROM public.profiles AS p
ON CONFLICT (owner_id) DO NOTHING;

INSERT INTO public.subscription_audit_logs (
    owner_id, actor_type, actor_id, action,
    previous_plan_code, new_plan_code, previous_status, new_status, metadata
)
SELECT
    us.owner_id,
    'MIGRATION',
    'phase6a_202612110001',
    'BETA_GRANDFATHER_BACKFILL',
    NULL,
    us.plan_code,
    NULL,
    us.status,
    pg_catalog.jsonb_build_object('note', 'Preserved existing Closed Beta access during Phase 6A migration')
FROM public.user_subscriptions AS us
WHERE us.beta_grandfathered = TRUE
  AND NOT EXISTS (
      SELECT 1
      FROM public.subscription_audit_logs AS al
      WHERE al.owner_id = us.owner_id
        AND al.action = 'BETA_GRANDFATHER_BACKFILL'
  );

-- Update new-user trigger so future accounts receive a default FREE subscription row
CREATE OR REPLACE FUNCTION public.handle_new_auth_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    INSERT INTO public.profiles (id, email, display_name)
    VALUES (
        NEW.id,
        COALESCE(NEW.email, ''),
        COALESCE(NEW.raw_user_meta_data->>'display_name', '')
    )
    ON CONFLICT (id) DO UPDATE SET
        email = EXCLUDED.email,
        updated_at = pg_catalog.now();

    INSERT INTO public.user_subscriptions (
        owner_id, plan_code, status, beta_grandfathered, billing_provider
    )
    VALUES (NEW.id, 'FREE', 'ACTIVE', FALSE, 'NONE')
    ON CONFLICT (owner_id) DO NOTHING;

    RETURN NEW;
END;
$$;

-- -----------------------------------------------------------------------------
-- 6. HARDENED SECURITY DEFINER RPCs (Empty search_path, atomic quota checks)
-- -----------------------------------------------------------------------------

-- 6A. Resolve authoritative effective entitlements & live active device count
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
DECLARE
    v_sub RECORD;
    v_plan RECORD;
    v_ovr RECORD;
    v_eff_plan_code TEXT := 'FREE';
    v_eff_status TEXT := 'ACTIVE';
    v_eff_beta BOOLEAN := FALSE;
    v_active_devices INTEGER := 0;
    v_max_devices INTEGER;
    v_tel_days INTEGER;
    v_inc_days INTEGER;
    v_max_inc INTEGER;
    v_tm BOOLEAN;
    v_pdf BOOLEAN;
    v_json BOOLEAN;
    v_fleet BOOLEAN;
    v_now TIMESTAMPTZ := pg_catalog.now();
BEGIN
    SELECT us.plan_code, us.status, us.beta_grandfathered
    INTO v_sub
    FROM public.user_subscriptions AS us
    WHERE us.owner_id = p_owner_id;

    IF FOUND THEN
        v_eff_status := v_sub.status;
        v_eff_beta := v_sub.beta_grandfathered OR (v_sub.status = 'BETA_GRANDFATHERED');
        IF v_sub.status IN ('ACTIVE', 'TRIALING', 'BETA_GRANDFATHERED') THEN
            v_eff_plan_code := v_sub.plan_code;
        ELSE
            -- PAST_DUE / CANCELED safely degrade to FREE limits without deleting data
            v_eff_plan_code := 'FREE';
        END IF;
    END IF;

    SELECT sp.*
    INTO v_plan
    FROM public.subscription_plans AS sp
    WHERE sp.plan_code = v_eff_plan_code;

    IF NOT FOUND THEN
        SELECT sp.* INTO v_plan FROM public.subscription_plans AS sp WHERE sp.plan_code = 'FREE';
    END IF;

    v_max_devices := v_plan.max_active_devices;
    v_tel_days := v_plan.telemetry_retention_days;
    v_inc_days := v_plan.incident_retention_days;
    v_max_inc := v_plan.max_incidents_per_device;
    v_tm := v_plan.cloud_time_machine_enabled;
    v_pdf := v_plan.forensic_pdf_export_enabled;
    v_json := v_plan.forensic_json_export_enabled;
    v_fleet := v_plan.fleet_analytics_enabled;

    SELECT ov.*
    INTO v_ovr
    FROM public.subscription_entitlement_overrides AS ov
    WHERE ov.owner_id = p_owner_id
      AND (ov.expires_at IS NULL OR ov.expires_at > v_now);

    IF FOUND THEN
        v_max_devices := COALESCE(v_ovr.max_active_devices, v_max_devices);
        v_tel_days := COALESCE(v_ovr.telemetry_retention_days, v_tel_days);
        v_inc_days := COALESCE(v_ovr.incident_retention_days, v_inc_days);
        v_max_inc := COALESCE(v_ovr.max_incidents_per_device, v_max_inc);
        v_tm := COALESCE(v_ovr.cloud_time_machine_enabled, v_tm);
        v_pdf := COALESCE(v_ovr.forensic_pdf_export_enabled, v_pdf);
        v_json := COALESCE(v_ovr.forensic_json_export_enabled, v_json);
        v_fleet := COALESCE(v_ovr.fleet_analytics_enabled, v_fleet);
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

-- 6A-bis. Zero-argument RLS entitlement helpers bound strictly to auth.uid()
--         Prevents direct PostgREST bypasses on telemetry history & Time Machine
--         snapshots without exposing any other tenant's entitlements.
--         Fails closed when auth.uid() is NULL or subscription row is missing.
CREATE OR REPLACE FUNCTION public.current_user_telemetry_retention_days()
RETURNS INTEGER
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_uid UUID := auth.uid();
    v_ent RECORD;
BEGIN
    IF v_uid IS NULL THEN
        RETURN 0;
    END IF;

    SELECT e.telemetry_retention_days
    INTO v_ent
    FROM public.get_effective_entitlements(v_uid) AS e;

    IF NOT FOUND OR v_ent.telemetry_retention_days IS NULL THEN
        RETURN 3;
    END IF;

    -- GREATEST / LEAST are built-in SQL MinMaxExpr grammar constructs (not pg_catalog functions)
    RETURN GREATEST(1, LEAST(90, v_ent.telemetry_retention_days));
END;
$$;

CREATE OR REPLACE FUNCTION public.current_user_has_time_machine()
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_uid UUID := auth.uid();
    v_ent RECORD;
BEGIN
    IF v_uid IS NULL THEN
        RETURN FALSE;
    END IF;

    SELECT e.cloud_time_machine_enabled
    INTO v_ent
    FROM public.get_effective_entitlements(v_uid) AS e;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    RETURN COALESCE(v_ent.cloud_time_machine_enabled, FALSE);
END;
$$;

-- 6B. Server-only subscription state change RPC with immutable audit record
--     Never touches or deletes devices, telemetry, or incident rows on downgrade!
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

    IF p_status NOT IN ('ACTIVE', 'TRIALING', 'PAST_DUE', 'CANCELED', 'BETA_GRANDFATHERED') THEN
        RAISE EXCEPTION 'INVALID_SUBSCRIPTION_STATUS' USING ERRCODE = '22023';
    END IF;

    IF p_billing_provider NOT IN ('NONE', 'BETA_COMPLIMENTARY', 'MOCK_BETA', 'RAZORPAY', 'STRIPE') THEN
        RAISE EXCEPTION 'INVALID_BILLING_PROVIDER' USING ERRCODE = '22023';
    END IF;

    IF p_actor_type NOT IN ('SYSTEM', 'ADMIN', 'BILLING_WEBHOOK', 'MIGRATION') THEN
        RAISE EXCEPTION 'INVALID_ACTOR_TYPE' USING ERRCODE = '22023';
    END IF;

    -- Serialize concurrent admin/webhook subscription mutations per account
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

-- 6C. Upgrade atomic_pair_device with per-owner row lock + concurrent quota enforcement!
--     Serializes concurrent pairing attempts on the owner's profiles row so two
--     simultaneous enrollments cannot race past max_active_devices.
--     Re-pairing/rotating an existing ACTIVE device is permitted even at/over quota.
CREATE OR REPLACE FUNCTION public.atomic_pair_device(
    p_code_hash TEXT,
    p_agent_device_id TEXT,
    p_hostname_hash TEXT,
    p_os_family TEXT,
    p_os_release TEXT,
    p_architecture TEXT,
    p_cpu_count INTEGER,
    p_label TEXT,
    p_key_prefix TEXT,
    p_secret_hash TEXT
)
RETURNS TABLE (
    device_uuid UUID,
    owner_id UUID,
    credential_id UUID,
    paired_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_pc RECORD;
    v_existing RECORD;
    v_ent RECORD;
    v_device_id UUID;
    v_cred_id UUID;
    v_now TIMESTAMPTZ := pg_catalog.now();
BEGIN
    -- 1. Atomically claim unused, non-revoked, unexpired pairing code
    UPDATE public.pairing_codes AS pc
    SET used_at = v_now
    WHERE pc.code_hash = p_code_hash
      AND pc.used_at IS NULL
      AND pc.revoked_at IS NULL
      AND pc.expires_at > v_now
    RETURNING pc.id, pc.owner_id, pc.target_device_id, pc.label
    INTO v_pc;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'INVALID_OR_EXPIRED_PAIRING_CODE' USING ERRCODE = '28000';
    END IF;

    -- 2. Serialize concurrent enrollments per owner via transaction advisory lock + profile row lock
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_pc.owner_id::text, 6101));
    PERFORM 1
    FROM public.profiles AS p
    WHERE p.id = v_pc.owner_id
    FOR UPDATE;

    IF v_pc.target_device_id IS NOT NULL THEN
        SELECT d.id, d.status
        INTO v_existing
        FROM public.devices AS d
        WHERE d.id = v_pc.target_device_id
          AND d.owner_id = v_pc.owner_id
        FOR UPDATE;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'TARGET_DEVICE_NOT_FOUND' USING ERRCODE = 'P0002';
        END IF;

        IF v_existing.status = 'REVOKED' THEN
            RAISE EXCEPTION 'REVOKED_DEVICE_CANNOT_BE_REACTIVATED' USING ERRCODE = '42501';
        END IF;

        UPDATE public.devices AS d
        SET agent_device_id = p_agent_device_id,
            hostname_hash = p_hostname_hash,
            os_family = p_os_family,
            os_release = p_os_release,
            architecture = p_architecture,
            cpu_count = p_cpu_count,
            last_seen_at = v_now,
            updated_at = v_now
        WHERE d.id = v_pc.target_device_id
          AND d.owner_id = v_pc.owner_id;

        v_device_id := v_pc.target_device_id;
    ELSE
        SELECT d.id, d.status
        INTO v_existing
        FROM public.devices AS d
        WHERE d.owner_id = v_pc.owner_id
          AND d.agent_device_id = p_agent_device_id
        FOR UPDATE;

        IF FOUND THEN
            IF v_existing.status = 'REVOKED' THEN
                RAISE EXCEPTION 'REVOKED_DEVICE_CANNOT_BE_REACTIVATED' USING ERRCODE = '42501';
            END IF;

            UPDATE public.devices AS d
            SET label = COALESCE(NULLIF(p_label, ''), v_pc.label, d.label),
                hostname_hash = p_hostname_hash,
                os_family = p_os_family,
                os_release = p_os_release,
                architecture = p_architecture,
                cpu_count = p_cpu_count,
                last_seen_at = v_now,
                updated_at = v_now
            WHERE d.id = v_existing.id
              AND d.owner_id = v_pc.owner_id;

            v_device_id := v_existing.id;
        ELSE
            -- New active device enrollment: fail-closed plan active-device quota check under owner lock!
            SELECT * INTO v_ent FROM public.get_effective_entitlements(v_pc.owner_id);
            IF NOT FOUND OR v_ent.max_active_devices IS NULL OR v_ent.active_device_count >= v_ent.max_active_devices THEN
                RAISE EXCEPTION 'DEVICE_QUOTA_EXCEEDED' USING ERRCODE = '42501';
            END IF;

            INSERT INTO public.devices (
                owner_id, agent_device_id, label, hostname_hash,
                os_family, os_release, architecture, cpu_count,
                status, last_seen_at
            )
            VALUES (
                v_pc.owner_id,
                p_agent_device_id,
                COALESCE(NULLIF(p_label, ''), v_pc.label, 'Workstation'),
                p_hostname_hash,
                p_os_family,
                p_os_release,
                p_architecture,
                p_cpu_count,
                'ACTIVE',
                v_now
            )
            RETURNING id INTO v_device_id;
        END IF;
    END IF;

    -- 3. Supersede any prior active credentials for this device atomically
    UPDATE public.device_credentials AS dc
    SET status = 'ROTATED',
        revoked_at = v_now,
        revoked_reason = 'Superseded by new device pairing'
    WHERE dc.device_id = v_device_id
      AND dc.owner_id = v_pc.owner_id
      AND dc.status = 'ACTIVE';

    -- 4. Issue fresh revocable credential (hash only)
    INSERT INTO public.device_credentials (
        device_id, owner_id, key_prefix, secret_hash, status
    )
    VALUES (
        v_device_id, v_pc.owner_id, p_key_prefix, p_secret_hash, 'ACTIVE'
    )
    RETURNING id INTO v_cred_id;

    RETURN QUERY SELECT v_device_id, v_pc.owner_id, v_cred_id, v_now;
END;
$$;
