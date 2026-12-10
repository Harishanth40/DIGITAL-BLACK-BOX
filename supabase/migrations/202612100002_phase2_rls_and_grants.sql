-- =============================================================================
-- DIGITAL BLACK BOX — PHASE 2 ROW LEVEL SECURITY & LEAST-PRIVILEGE GRANTS
-- Targeted per-object revocations only (never schema-wide ALL TABLES/FUNCTIONS).
-- Explicit least-privilege grants for both `authenticated` and `service_role`.
-- Zero privileges for `anon`. Single-transaction safe on a fresh Supabase project.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. ENABLE & FORCE ROW LEVEL SECURITY ON EVERY APPLICATION TABLE
-- -----------------------------------------------------------------------------
ALTER TABLE public.profiles            ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.devices             ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.pairing_codes       ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.device_credentials  ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.telemetry_batches   ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incidents           ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incident_events     ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incident_snapshots  ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ingest_rate_limits  ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.pairing_rate_limits ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.profiles            FORCE ROW LEVEL SECURITY;
ALTER TABLE public.devices             FORCE ROW LEVEL SECURITY;
ALTER TABLE public.pairing_codes       FORCE ROW LEVEL SECURITY;
ALTER TABLE public.device_credentials  FORCE ROW LEVEL SECURITY;
ALTER TABLE public.telemetry_batches   FORCE ROW LEVEL SECURITY;
ALTER TABLE public.incidents           FORCE ROW LEVEL SECURITY;
ALTER TABLE public.incident_events     FORCE ROW LEVEL SECURITY;
ALTER TABLE public.incident_snapshots  FORCE ROW LEVEL SECURITY;
ALTER TABLE public.ingest_rate_limits  FORCE ROW LEVEL SECURITY;
ALTER TABLE public.pairing_rate_limits FORCE ROW LEVEL SECURITY;

-- -----------------------------------------------------------------------------
-- 2. TARGETED PRIVILEGE REVOCATIONS (APPLICATION-OWNED OBJECTS ONLY)
-- -----------------------------------------------------------------------------
REVOKE ALL ON TABLE public.profiles            FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.devices             FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.pairing_codes       FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.device_credentials  FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.telemetry_batches   FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.incidents           FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.incident_events     FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.incident_snapshots  FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.ingest_rate_limits  FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.pairing_rate_limits FROM PUBLIC, anon, authenticated, service_role;

-- Targeted revocations for every application-owned function by exact signature
REVOKE ALL ON FUNCTION public.set_updated_at_utc()
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.prevent_revoked_device_reactivation()
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.handle_new_auth_user()
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.check_and_increment_ingest_rate_limit(UUID, INTEGER)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.check_and_increment_pairing_rate_limit(TEXT, INTEGER)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.atomic_pair_device(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.atomic_rotate_device_credential(UUID, UUID, TEXT, TEXT)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.ingest_incident_atomic(
    UUID, UUID, TEXT, TEXT, TIMESTAMPTZ, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, INTEGER, DOUBLE PRECISION, DOUBLE PRECISION, DOUBLE PRECISION, INTEGER,
    JSONB, JSONB, JSONB, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.purge_expired_cloud_telemetry(UUID, INTEGER, INTEGER, INTEGER)
    FROM PUBLIC, anon, authenticated, service_role;

-- -----------------------------------------------------------------------------
-- 3. EXPLICIT LEAST-PRIVILEGE GRANTS FOR `service_role` (EDGE FUNCTIONS ONLY)
-- Do not rely on Supabase automatic grants.
-- -----------------------------------------------------------------------------
GRANT USAGE ON SCHEMA public TO service_role;

GRANT SELECT, UPDATE (retention_days, incident_retention_days, updated_at)
    ON TABLE public.profiles TO service_role;

GRANT SELECT, INSERT, UPDATE
    ON TABLE public.devices TO service_role;

GRANT SELECT, INSERT, UPDATE
    ON TABLE public.pairing_codes TO service_role;

GRANT SELECT, INSERT, UPDATE
    ON TABLE public.device_credentials TO service_role;

GRANT SELECT, INSERT
    ON TABLE public.telemetry_batches TO service_role;

GRANT SELECT, INSERT
    ON TABLE public.incidents TO service_role;

GRANT SELECT, INSERT
    ON TABLE public.incident_events TO service_role;

GRANT SELECT, INSERT
    ON TABLE public.incident_snapshots TO service_role;

-- Edge Function SECURITY DEFINER RPC execution grants (service_role ONLY)
GRANT EXECUTE ON FUNCTION public.check_and_increment_ingest_rate_limit(UUID, INTEGER)
    TO service_role;

GRANT EXECUTE ON FUNCTION public.check_and_increment_pairing_rate_limit(TEXT, INTEGER)
    TO service_role;

GRANT EXECUTE ON FUNCTION public.atomic_pair_device(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT)
    TO service_role;

GRANT EXECUTE ON FUNCTION public.atomic_rotate_device_credential(UUID, UUID, TEXT, TEXT)
    TO service_role;

GRANT EXECUTE ON FUNCTION public.ingest_incident_atomic(
    UUID, UUID, TEXT, TEXT, TIMESTAMPTZ, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, INTEGER, DOUBLE PRECISION, DOUBLE PRECISION, DOUBLE PRECISION, INTEGER,
    JSONB, JSONB, JSONB, JSONB
) TO service_role;

GRANT EXECUTE ON FUNCTION public.purge_expired_cloud_telemetry(UUID, INTEGER, INTEGER, INTEGER)
    TO service_role;

-- -----------------------------------------------------------------------------
-- 4. MINIMUM REQUIRED GRANTS FOR `authenticated` CUSTOMERS
-- Security invariants:
--   * `anon` receives ZERO privileges on application tables/functions.
--   * `devices` UPDATE excludes `status` and `revoked_at` (server-side only).
--   * `pairing_codes` and `device_credentials` exclude hash columns from SELECT.
--   * Rate-limit tables receive ZERO grants for `authenticated`.
-- -----------------------------------------------------------------------------
GRANT USAGE ON SCHEMA public TO authenticated;

GRANT SELECT, UPDATE (display_name, retention_days, incident_retention_days, updated_at)
    ON TABLE public.profiles TO authenticated;

GRANT SELECT, UPDATE (label, updated_at)
    ON TABLE public.devices TO authenticated;

GRANT SELECT (id, owner_id, target_device_id, code_prefix, label, expires_at, used_at, revoked_at, created_at)
    ON TABLE public.pairing_codes TO authenticated;

GRANT SELECT (id, device_id, owner_id, key_prefix, status, last_used_at, revoked_at, revoked_reason, created_at)
    ON TABLE public.device_credentials TO authenticated;

GRANT SELECT, DELETE ON TABLE public.telemetry_batches  TO authenticated;
GRANT SELECT, DELETE ON TABLE public.incidents          TO authenticated;
GRANT SELECT, DELETE ON TABLE public.incident_events    TO authenticated;
GRANT SELECT, DELETE ON TABLE public.incident_snapshots TO authenticated;

-- -----------------------------------------------------------------------------
-- 5. MULTI-TENANT RLS POLICIES (authenticated users see/manage ONLY own rows)
-- -----------------------------------------------------------------------------

-- PROFILES
DROP POLICY IF EXISTS profiles_select_own ON public.profiles;
CREATE POLICY profiles_select_own ON public.profiles
    FOR SELECT TO authenticated
    USING (id = auth.uid());

DROP POLICY IF EXISTS profiles_update_own ON public.profiles;
CREATE POLICY profiles_update_own ON public.profiles
    FOR UPDATE TO authenticated
    USING (id = auth.uid())
    WITH CHECK (id = auth.uid());

-- DEVICES (Direct UPDATE restricted to own ACTIVE devices only; status/revoked_at unmodifiable)
DROP POLICY IF EXISTS devices_select_own ON public.devices;
CREATE POLICY devices_select_own ON public.devices
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

DROP POLICY IF EXISTS devices_update_own ON public.devices;
CREATE POLICY devices_update_own ON public.devices
    FOR UPDATE TO authenticated
    USING (owner_id = auth.uid() AND status = 'ACTIVE')
    WITH CHECK (owner_id = auth.uid() AND status = 'ACTIVE');

-- PAIRING CODES
DROP POLICY IF EXISTS pairing_codes_select_own ON public.pairing_codes;
CREATE POLICY pairing_codes_select_own ON public.pairing_codes
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

-- DEVICE CREDENTIALS
DROP POLICY IF EXISTS device_credentials_select_own ON public.device_credentials;
CREATE POLICY device_credentials_select_own ON public.device_credentials
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

-- TELEMETRY BATCHES
DROP POLICY IF EXISTS telemetry_batches_select_own ON public.telemetry_batches;
CREATE POLICY telemetry_batches_select_own ON public.telemetry_batches
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

DROP POLICY IF EXISTS telemetry_batches_delete_own ON public.telemetry_batches;
CREATE POLICY telemetry_batches_delete_own ON public.telemetry_batches
    FOR DELETE TO authenticated
    USING (owner_id = auth.uid());

-- INCIDENTS
DROP POLICY IF EXISTS incidents_select_own ON public.incidents;
CREATE POLICY incidents_select_own ON public.incidents
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

DROP POLICY IF EXISTS incidents_delete_own ON public.incidents;
CREATE POLICY incidents_delete_own ON public.incidents
    FOR DELETE TO authenticated
    USING (owner_id = auth.uid());

-- INCIDENT EVENTS
DROP POLICY IF EXISTS incident_events_select_own ON public.incident_events;
CREATE POLICY incident_events_select_own ON public.incident_events
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

DROP POLICY IF EXISTS incident_events_delete_own ON public.incident_events;
CREATE POLICY incident_events_delete_own ON public.incident_events
    FOR DELETE TO authenticated
    USING (owner_id = auth.uid());

-- INCIDENT SNAPSHOTS
DROP POLICY IF EXISTS incident_snapshots_select_own ON public.incident_snapshots;
CREATE POLICY incident_snapshots_select_own ON public.incident_snapshots
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

DROP POLICY IF EXISTS incident_snapshots_delete_own ON public.incident_snapshots;
CREATE POLICY incident_snapshots_delete_own ON public.incident_snapshots
    FOR DELETE TO authenticated
    USING (owner_id = auth.uid());
