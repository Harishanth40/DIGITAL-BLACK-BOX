-- =============================================================================
-- DIGITAL BLACK BOX — PHASE 6A SUBSCRIPTION RLS & LEAST-PRIVILEGE GRANTS
-- Targeted per-object revocations only (never schema-wide revocations).
-- Security invariants:
--   * `anon` has ZERO privileges on all subscription tables & RPCs.
--   * `authenticated` has SELECT ONLY on active plans and their OWN subscription,
--     override, and audit rows — ZERO INSERT/UPDATE/DELETE privileges so users
--     can NEVER tamper with their own plan, status, or entitlements via PostgREST.
--   * `authenticated` UPDATE on `public.profiles` is narrowed to `display_name`
--     and `updated_at` only (retention updates occur solely via `device-manage`).
--   * Direct PostgREST reads on `telemetry_batches` and `incident_snapshots`
--     enforce plan retention windows and Cloud Time Machine entitlements at the
--     RLS layer without ever deleting underlying rows on downgrade.
--   * Audit logs allow INSERT/SELECT for `service_role` only (ZERO UPDATE/DELETE).
-- DO NOT EXECUTE AGAINST LIVE SUPABASE WITHOUT EXPLICIT OPERATOR APPROVAL.
-- =============================================================================

-- 1. ENABLE & FORCE ROW LEVEL SECURITY
ALTER TABLE public.subscription_plans                 ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_subscriptions                 ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.subscription_entitlement_overrides ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.subscription_audit_logs            ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.subscription_plans                 FORCE ROW LEVEL SECURITY;
ALTER TABLE public.user_subscriptions                 FORCE ROW LEVEL SECURITY;
ALTER TABLE public.subscription_entitlement_overrides FORCE ROW LEVEL SECURITY;
ALTER TABLE public.subscription_audit_logs            FORCE ROW LEVEL SECURITY;

-- 2. TARGETED PER-OBJECT PRIVILEGE REVOCATIONS
REVOKE ALL ON TABLE public.subscription_plans                 FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.user_subscriptions                 FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.subscription_entitlement_overrides FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.subscription_audit_logs            FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.handle_new_auth_user()
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.prevent_subscription_audit_update()
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.get_effective_entitlements(UUID)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.current_user_telemetry_retention_days()
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.current_user_has_time_machine()
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.set_user_subscription_admin(UUID, TEXT, TEXT, BOOLEAN, TEXT, TEXT, TEXT, TEXT)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.atomic_pair_device(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT)
    FROM PUBLIC, anon, authenticated, service_role;

-- 3. EXPLICIT LEAST-PRIVILEGE GRANTS FOR `service_role` (EDGE FUNCTIONS / ADMIN ONLY)
GRANT SELECT ON TABLE public.subscription_plans TO service_role;
GRANT SELECT, INSERT, UPDATE ON TABLE public.user_subscriptions TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.subscription_entitlement_overrides TO service_role;
GRANT SELECT, INSERT ON TABLE public.subscription_audit_logs TO service_role;

GRANT EXECUTE ON FUNCTION public.get_effective_entitlements(UUID) TO service_role;
GRANT EXECUTE ON FUNCTION public.current_user_telemetry_retention_days() TO service_role;
GRANT EXECUTE ON FUNCTION public.current_user_has_time_machine() TO service_role;
GRANT EXECUTE ON FUNCTION public.set_user_subscription_admin(UUID, TEXT, TEXT, BOOLEAN, TEXT, TEXT, TEXT, TEXT) TO service_role;
GRANT EXECUTE ON FUNCTION public.atomic_pair_device(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT) TO service_role;

-- 4. MINIMUM READ-ONLY GRANTS FOR `authenticated` CUSTOMERS (ZERO WRITE GRANTS!)
GRANT SELECT ON TABLE public.subscription_plans TO authenticated;
GRANT SELECT (
    owner_id, plan_code, status, beta_grandfathered, billing_provider,
    current_period_start, current_period_end, cancel_at_period_end,
    downgrade_target_plan_code, created_at, updated_at
) ON TABLE public.user_subscriptions TO authenticated;

GRANT SELECT (
    owner_id, max_active_devices, telemetry_retention_days, incident_retention_days,
    max_incidents_per_device, cloud_time_machine_enabled, forensic_pdf_export_enabled,
    forensic_json_export_enabled, fleet_analytics_enabled, expires_at, updated_at
) ON TABLE public.subscription_entitlement_overrides TO authenticated;

GRANT SELECT (
    id, owner_id, actor_type, action, previous_plan_code, new_plan_code,
    previous_status, new_status, created_at
) ON TABLE public.subscription_audit_logs TO authenticated;

-- Zero-argument RLS helpers bound strictly to auth.uid() (safe for authenticated RLS evaluation; zero anon access)
GRANT EXECUTE ON FUNCTION public.current_user_telemetry_retention_days() TO authenticated;
GRANT EXECUTE ON FUNCTION public.current_user_has_time_machine() TO authenticated;

-- 5. MULTI-TENANT RLS POLICIES (Strict tenant isolation; read-only for customers)
DROP POLICY IF EXISTS subscription_plans_select_active ON public.subscription_plans;
CREATE POLICY subscription_plans_select_active ON public.subscription_plans
    FOR SELECT TO authenticated
    USING (is_active = TRUE);

DROP POLICY IF EXISTS user_subscriptions_select_own ON public.user_subscriptions;
CREATE POLICY user_subscriptions_select_own ON public.user_subscriptions
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

DROP POLICY IF EXISTS subscription_overrides_select_own ON public.subscription_entitlement_overrides;
CREATE POLICY subscription_overrides_select_own ON public.subscription_entitlement_overrides
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

DROP POLICY IF EXISTS subscription_audit_logs_select_own ON public.subscription_audit_logs;
CREATE POLICY subscription_audit_logs_select_own ON public.subscription_audit_logs
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

-- 6. CLOSE DIRECT POSTREST ENTITLEMENT BYPASSES ON PHASE 2 CUSTOMER TABLES
--    6A. Prevent direct PostgREST tampering with profiles.retention_days / incident_retention_days
--        (retention changes go exclusively through the `device-manage` Edge Function, which clamps to plan limits).
REVOKE UPDATE ON TABLE public.profiles FROM authenticated;
GRANT UPDATE (display_name, updated_at) ON TABLE public.profiles TO authenticated;

--    6B. Enforce plan telemetry history window on direct PostgREST SELECT without deleting older rows
--        (downgraded users keep older batches safely preserved in DB; upgrading restores visibility).
DROP POLICY IF EXISTS telemetry_batches_select_own ON public.telemetry_batches;
CREATE POLICY telemetry_batches_select_own ON public.telemetry_batches
    FOR SELECT TO authenticated
    USING (
        owner_id = auth.uid()
        AND window_end >= pg_catalog.now() - pg_catalog.make_interval(
            days => public.current_user_telemetry_retention_days()
        )
    );

--    6C. Enforce Cloud Time Machine entitlement on direct PostgREST SELECT of 5-minute incident snapshots
--        (FREE users retain access to `incidents` summaries & `incident_events`, plus own-row DELETE cascade).
DROP POLICY IF EXISTS incident_snapshots_select_own ON public.incident_snapshots;
CREATE POLICY incident_snapshots_select_own ON public.incident_snapshots
    FOR SELECT TO authenticated
    USING (
        owner_id = auth.uid()
        AND public.current_user_has_time_machine()
    );
