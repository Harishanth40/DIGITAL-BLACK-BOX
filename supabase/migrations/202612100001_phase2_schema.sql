-- =============================================================================
-- DIGITAL BLACK BOX — PHASE 2 CLOUD SCHEMA MIGRATION (HARDENED PRE-DEPLOYMENT)
-- Target: Supabase PostgreSQL 15+ (single-transaction safe on fresh project)
-- Uses built-in gen_random_uuid() and TIMESTAMPTZ now() throughout.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- SHARED TRIGGER HELPERS (Empty search_path, fully qualified references)
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.set_updated_at_utc()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    NEW.updated_at := pg_catalog.now();
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.prevent_revoked_device_reactivation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    IF OLD.status = 'REVOKED' AND NEW.status <> 'REVOKED' THEN
        RAISE EXCEPTION 'Revoked devices cannot be reactivated. Register a new device identity instead.'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

-- -----------------------------------------------------------------------------
-- 1. PROFILES (1:1 with auth.users, includes bounded telemetry & incident retention)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.profiles (
    id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    retention_days INTEGER NOT NULL DEFAULT 14 CHECK (retention_days BETWEEN 1 AND 90),
    incident_retention_days INTEGER NOT NULL DEFAULT 90 CHECK (incident_retention_days BETWEEN 7 AND 365),
    max_incidents_per_device INTEGER NOT NULL DEFAULT 250 CHECK (max_incidents_per_device BETWEEN 20 AND 1000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
);

DROP TRIGGER IF EXISTS trg_profiles_updated_at ON public.profiles;
CREATE TRIGGER trg_profiles_updated_at
    BEFORE UPDATE ON public.profiles
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();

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
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
    AFTER INSERT ON auth.users
    FOR EACH ROW EXECUTE FUNCTION public.handle_new_auth_user();

-- -----------------------------------------------------------------------------
-- 2. DEVICES (Multi-tenant registered host devices; irrevocable once REVOKED)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.devices (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    agent_device_id TEXT NOT NULL CHECK (pg_catalog.char_length(agent_device_id) BETWEEN 6 AND 128),
    label TEXT NOT NULL DEFAULT 'Workstation' CHECK (pg_catalog.char_length(label) BETWEEN 1 AND 120),
    hostname_hash TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(hostname_hash) <= 64),
    os_family TEXT NOT NULL DEFAULT 'unknown' CHECK (pg_catalog.char_length(os_family) <= 64),
    os_release TEXT NOT NULL DEFAULT 'unknown' CHECK (pg_catalog.char_length(os_release) <= 64),
    architecture TEXT NOT NULL DEFAULT 'unknown' CHECK (pg_catalog.char_length(architecture) <= 64),
    cpu_count INTEGER NOT NULL DEFAULT 1 CHECK (cpu_count BETWEEN 1 AND 1024),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
    last_seen_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    CONSTRAINT uq_devices_owner_agent_id UNIQUE (owner_id, agent_device_id),
    CONSTRAINT uq_devices_id_owner UNIQUE (id, owner_id)
);

CREATE INDEX IF NOT EXISTS idx_devices_owner_status
    ON public.devices (owner_id, status);
CREATE INDEX IF NOT EXISTS idx_devices_owner_last_seen
    ON public.devices (owner_id, last_seen_at DESC);

DROP TRIGGER IF EXISTS trg_devices_updated_at ON public.devices;
CREATE TRIGGER trg_devices_updated_at
    BEFORE UPDATE ON public.devices
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();

DROP TRIGGER IF EXISTS trg_devices_prevent_reactivation ON public.devices;
CREATE TRIGGER trg_devices_prevent_reactivation
    BEFORE UPDATE ON public.devices
    FOR EACH ROW EXECUTE FUNCTION public.prevent_revoked_device_reactivation();

-- -----------------------------------------------------------------------------
-- 3. PAIRING_CODES (Short-lived, single-use, hashed; composite FK on target_device)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.pairing_codes (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    target_device_id UUID,
    code_hash TEXT NOT NULL UNIQUE,
    code_prefix TEXT NOT NULL CHECK (pg_catalog.char_length(code_prefix) BETWEEN 2 AND 16),
    label TEXT NOT NULL DEFAULT 'Workstation' CHECK (pg_catalog.char_length(label) BETWEEN 1 AND 120),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    CONSTRAINT chk_pairing_expiry CHECK (expires_at > created_at),
    CONSTRAINT fk_pairing_codes_target_device_owner
        FOREIGN KEY (target_device_id, owner_id)
        REFERENCES public.devices (id, owner_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_pairing_codes_owner_created
    ON public.pairing_codes (owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_pairing_codes_expires_at
    ON public.pairing_codes (expires_at);
CREATE INDEX IF NOT EXISTS idx_pairing_codes_target_device
    ON public.pairing_codes (target_device_id)
    WHERE target_device_id IS NOT NULL;

-- -----------------------------------------------------------------------------
-- 4. DEVICE_CREDENTIALS (Revocable, rotatable, hash-only; composite FK)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.device_credentials (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    device_id UUID NOT NULL,
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    key_prefix TEXT NOT NULL CHECK (pg_catalog.char_length(key_prefix) BETWEEN 4 AND 32),
    secret_hash TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ROTATED', 'REVOKED')),
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoked_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    CONSTRAINT fk_device_credentials_device_owner
        FOREIGN KEY (device_id, owner_id)
        REFERENCES public.devices (id, owner_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_device_credentials_device_status
    ON public.device_credentials (device_id, status);
CREATE INDEX IF NOT EXISTS idx_device_credentials_owner_status
    ON public.device_credentials (owner_id, status);

-- -----------------------------------------------------------------------------
-- 5. TELEMETRY_BATCHES (Aggregated ~1-minute telemetry summaries; composite FK)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.telemetry_batches (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    device_id UUID NOT NULL,
    idempotency_key TEXT NOT NULL CHECK (pg_catalog.char_length(idempotency_key) BETWEEN 8 AND 128),
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    sample_count INTEGER NOT NULL CHECK (sample_count BETWEEN 1 AND 10000),
    cpu_avg DOUBLE PRECISION NOT NULL CHECK (cpu_avg BETWEEN 0 AND 100),
    cpu_max DOUBLE PRECISION NOT NULL CHECK (cpu_max BETWEEN 0 AND 100),
    memory_avg DOUBLE PRECISION NOT NULL CHECK (memory_avg BETWEEN 0 AND 100),
    memory_max DOUBLE PRECISION NOT NULL CHECK (memory_max BETWEEN 0 AND 100),
    disk_avg DOUBLE PRECISION NOT NULL CHECK (disk_avg BETWEEN 0 AND 100),
    disk_max DOUBLE PRECISION NOT NULL CHECK (disk_max BETWEEN 0 AND 100),
    net_sent_bytes BIGINT NOT NULL DEFAULT 0 CHECK (net_sent_bytes >= 0),
    net_recv_bytes BIGINT NOT NULL DEFAULT 0 CHECK (net_recv_bytes >= 0),
    received_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    CONSTRAINT chk_telemetry_window CHECK (window_end >= window_start),
    CONSTRAINT uq_telemetry_batches_idempotency UNIQUE (device_id, idempotency_key),
    CONSTRAINT fk_telemetry_batches_device_owner
        FOREIGN KEY (device_id, owner_id)
        REFERENCES public.devices (id, owner_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_telemetry_batches_owner_window
    ON public.telemetry_batches (owner_id, window_end DESC);
CREATE INDEX IF NOT EXISTS idx_telemetry_batches_device_window
    ON public.telemetry_batches (device_id, window_end DESC);

-- -----------------------------------------------------------------------------
-- 6. INCIDENTS (Real host incidents only; composite FK & composite parent UK)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.incidents (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    device_id UUID NOT NULL,
    local_incident_id TEXT NOT NULL CHECK (pg_catalog.char_length(local_incident_id) BETWEEN 3 AND 128),
    idempotency_key TEXT NOT NULL CHECK (pg_catalog.char_length(idempotency_key) BETWEEN 8 AND 128),
    occurred_at TIMESTAMPTZ NOT NULL,
    title TEXT NOT NULL CHECK (pg_catalog.char_length(title) BETWEEN 1 AND 300),
    severity TEXT NOT NULL CHECK (severity IN ('INFO', 'WARN', 'CRITICAL')),
    category TEXT NOT NULL CHECK (pg_catalog.char_length(category) BETWEEN 1 AND 64),
    summary TEXT NOT NULL CHECK (pg_catalog.char_length(summary) <= 2000),
    verification_status TEXT NOT NULL CHECK (verification_status IN ('CONFIRMED', 'OBSERVED', 'SUSPECTED')),
    classification TEXT NOT NULL DEFAULT 'RESOURCE_ANOMALY' CHECK (pg_catalog.char_length(classification) <= 64),
    incident_type TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (pg_catalog.char_length(incident_type) <= 64),
    fingerprint TEXT NOT NULL DEFAULT '' CHECK (pg_catalog.char_length(fingerprint) <= 256),
    received_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    CONSTRAINT chk_incidents_not_simulated CHECK (
        pg_catalog.upper(local_incident_id) NOT LIKE 'SIM%'
        AND pg_catalog.upper(title) NOT LIKE '%SIMULATED%'
    ),
    CONSTRAINT uq_incidents_device_idempotency UNIQUE (device_id, idempotency_key),
    CONSTRAINT uq_incidents_device_local_id UNIQUE (device_id, local_incident_id),
    CONSTRAINT uq_incidents_id_device_owner UNIQUE (id, device_id, owner_id),
    CONSTRAINT fk_incidents_device_owner
        FOREIGN KEY (device_id, owner_id)
        REFERENCES public.devices (id, owner_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_incidents_owner_occurred
    ON public.incidents (owner_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_device_occurred
    ON public.incidents (device_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_device_fingerprint
    ON public.incidents (device_id, fingerprint, occurred_at DESC);

-- -----------------------------------------------------------------------------
-- 7. INCIDENT_EVENTS (3-column composite FK enforcing incident + device + owner)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.incident_events (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    incident_id UUID NOT NULL,
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    device_id UUID NOT NULL,
    event_order INTEGER NOT NULL CHECK (event_order >= 0),
    offset_seconds INTEGER NOT NULL,
    event_time TEXT NOT NULL CHECK (pg_catalog.char_length(event_time) <= 32),
    category TEXT NOT NULL CHECK (pg_catalog.char_length(category) <= 64),
    severity TEXT NOT NULL CHECK (severity IN ('INFO', 'WARN', 'CRITICAL')),
    message TEXT NOT NULL CHECK (pg_catalog.char_length(message) <= 1000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    CONSTRAINT uq_incident_events_order UNIQUE (incident_id, event_order),
    CONSTRAINT fk_incident_events_incident_device_owner
        FOREIGN KEY (incident_id, device_id, owner_id)
        REFERENCES public.incidents (id, device_id, owner_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_incident_events_incident_offset
    ON public.incident_events (incident_id, offset_seconds);
CREATE INDEX IF NOT EXISTS idx_incident_events_owner_incident
    ON public.incident_events (owner_id, incident_id);

-- -----------------------------------------------------------------------------
-- 8. INCIDENT_SNAPSHOTS (3-column composite FK enforcing incident + device + owner)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.incident_snapshots (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    incident_id UUID NOT NULL UNIQUE,
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    device_id UUID NOT NULL,
    window_seconds INTEGER NOT NULL DEFAULT 300 CHECK (window_seconds BETWEEN 30 AND 3600),
    sample_count INTEGER NOT NULL DEFAULT 0 CHECK (sample_count >= 0),
    cpu_peak DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (cpu_peak BETWEEN 0 AND 100),
    memory_peak DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (memory_peak BETWEEN 0 AND 100),
    disk_peak DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (disk_peak BETWEEN 0 AND 100),
    duration_seconds INTEGER NOT NULL DEFAULT 0 CHECK (duration_seconds >= 0),
    telemetry_series JSONB NOT NULL DEFAULT '[]'::jsonb,
    relationship_map JSONB NOT NULL DEFAULT '{}'::jsonb,
    detection_context JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    CONSTRAINT fk_incident_snapshots_incident_device_owner
        FOREIGN KEY (incident_id, device_id, owner_id)
        REFERENCES public.incidents (id, device_id, owner_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_incident_snapshots_owner_created
    ON public.incident_snapshots (owner_id, created_at DESC);

-- -----------------------------------------------------------------------------
-- 9. INTERNAL SERVERLESS RATE-LIMIT TABLES (RPC-only; zero direct client access)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.ingest_rate_limits (
    device_id UUID NOT NULL REFERENCES public.devices(id) ON DELETE CASCADE,
    window_bucket TIMESTAMPTZ NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 1 CHECK (request_count >= 1),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    PRIMARY KEY (device_id, window_bucket)
);

CREATE INDEX IF NOT EXISTS idx_ingest_rate_limits_bucket
    ON public.ingest_rate_limits (window_bucket);

CREATE TABLE IF NOT EXISTS public.pairing_rate_limits (
    client_key_hash TEXT NOT NULL CHECK (pg_catalog.char_length(client_key_hash) BETWEEN 16 AND 128),
    window_bucket TIMESTAMPTZ NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 1 CHECK (attempt_count >= 1),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    PRIMARY KEY (client_key_hash, window_bucket)
);

CREATE INDEX IF NOT EXISTS idx_pairing_rate_limits_bucket
    ON public.pairing_rate_limits (window_bucket);

-- -----------------------------------------------------------------------------
-- HARDENED SECURITY DEFINER RPCs (Empty search_path, fully qualified, atomic)
-- -----------------------------------------------------------------------------

-- 1. Timezone-safe per-device ingestion rate limiter
CREATE OR REPLACE FUNCTION public.check_and_increment_ingest_rate_limit(
    p_device_id UUID,
    p_max_requests INTEGER DEFAULT 30
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_bucket TIMESTAMPTZ := pg_catalog.date_trunc('minute', pg_catalog.now(), 'UTC');
    v_count INTEGER;
BEGIN
    INSERT INTO public.ingest_rate_limits (device_id, window_bucket, request_count, updated_at)
    VALUES (p_device_id, v_bucket, 1, pg_catalog.now())
    ON CONFLICT (device_id, window_bucket) DO UPDATE
        SET request_count = public.ingest_rate_limits.request_count + 1,
            updated_at = pg_catalog.now()
    RETURNING request_count INTO v_count;

    DELETE FROM public.ingest_rate_limits
    WHERE window_bucket < pg_catalog.now() - INTERVAL '1 hour';

    RETURN v_count <= p_max_requests;
END;
$$;

-- 2. Timezone-safe per-client pairing attempt rate limiter
CREATE OR REPLACE FUNCTION public.check_and_increment_pairing_rate_limit(
    p_client_key_hash TEXT,
    p_max_attempts INTEGER DEFAULT 10
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_bucket TIMESTAMPTZ := pg_catalog.date_trunc('minute', pg_catalog.now(), 'UTC');
    v_count INTEGER;
BEGIN
    INSERT INTO public.pairing_rate_limits (client_key_hash, window_bucket, attempt_count, updated_at)
    VALUES (p_client_key_hash, v_bucket, 1, pg_catalog.now())
    ON CONFLICT (client_key_hash, window_bucket) DO UPDATE
        SET attempt_count = public.pairing_rate_limits.attempt_count + 1,
            updated_at = pg_catalog.now()
    RETURNING attempt_count INTO v_count;

    DELETE FROM public.pairing_rate_limits
    WHERE window_bucket < pg_catalog.now() - INTERVAL '1 hour';

    RETURN v_count <= p_max_attempts;
END;
$$;

-- 3. Atomic single-use pairing + device registration + credential rotation/issuance
--    Refuses to reactivate any REVOKED device and rolls back cleanly on any failure.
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
    v_device_id UUID;
    v_cred_id UUID;
    v_now TIMESTAMPTZ := pg_catalog.now();
BEGIN
    -- Atomically claim unused, non-revoked, unexpired pairing code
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

    -- Supersede any prior active credentials for this device atomically
    UPDATE public.device_credentials AS dc
    SET status = 'ROTATED',
        revoked_at = v_now,
        revoked_reason = 'Superseded by new device pairing'
    WHERE dc.device_id = v_device_id
      AND dc.owner_id = v_pc.owner_id
      AND dc.status = 'ACTIVE';

    -- Issue fresh revocable credential (hash only)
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

-- 4. Atomic direct credential rotation (strictly refuses REVOKED devices)
CREATE OR REPLACE FUNCTION public.atomic_rotate_device_credential(
    p_owner_id UUID,
    p_device_id UUID,
    p_key_prefix TEXT,
    p_secret_hash TEXT
)
RETURNS TABLE (
    credential_id UUID,
    rotated_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_status TEXT;
    v_cred_id UUID;
    v_now TIMESTAMPTZ := pg_catalog.now();
BEGIN
    SELECT d.status INTO v_status
    FROM public.devices AS d
    WHERE d.id = p_device_id
      AND d.owner_id = p_owner_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'DEVICE_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    IF v_status = 'REVOKED' THEN
        RAISE EXCEPTION 'REVOKED_DEVICE_CANNOT_BE_ROTATED' USING ERRCODE = '42501';
    END IF;

    UPDATE public.device_credentials AS dc
    SET status = 'ROTATED',
        revoked_at = v_now,
        revoked_reason = 'Credential rotated by owner'
    WHERE dc.device_id = p_device_id
      AND dc.owner_id = p_owner_id
      AND dc.status = 'ACTIVE';

    INSERT INTO public.device_credentials (
        device_id, owner_id, key_prefix, secret_hash, status
    )
    VALUES (
        p_device_id, p_owner_id, p_key_prefix, p_secret_hash, 'ACTIVE'
    )
    RETURNING id INTO v_cred_id;

    RETURN QUERY SELECT v_cred_id, v_now;
END;
$$;

-- 5. Atomic idempotent incident + 5-minute snapshot + timeline events ingestion
CREATE OR REPLACE FUNCTION public.ingest_incident_atomic(
    p_owner_id UUID,
    p_device_id UUID,
    p_local_incident_id TEXT,
    p_idempotency_key TEXT,
    p_occurred_at TIMESTAMPTZ,
    p_title TEXT,
    p_severity TEXT,
    p_category TEXT,
    p_summary TEXT,
    p_verification_status TEXT,
    p_classification TEXT,
    p_incident_type TEXT,
    p_fingerprint TEXT,
    p_window_seconds INTEGER,
    p_sample_count INTEGER,
    p_cpu_peak DOUBLE PRECISION,
    p_memory_peak DOUBLE PRECISION,
    p_disk_peak DOUBLE PRECISION,
    p_duration_seconds INTEGER,
    p_telemetry_series JSONB,
    p_relationship_map JSONB,
    p_detection_context JSONB,
    p_events JSONB
)
RETURNS TABLE (
    incident_uuid UUID,
    was_duplicate BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_incident_id UUID;
    v_ev JSONB;
    v_idx INTEGER := 0;
    v_sev TEXT;
BEGIN
    -- Attempt idempotent insert; handle conflict on either idempotency_key or local_incident_id
    INSERT INTO public.incidents (
        owner_id, device_id, local_incident_id, idempotency_key,
        occurred_at, title, severity, category, summary,
        verification_status, classification, incident_type, fingerprint
    )
    VALUES (
        p_owner_id, p_device_id, p_local_incident_id, p_idempotency_key,
        p_occurred_at, p_title, p_severity, p_category, p_summary,
        p_verification_status, p_classification, p_incident_type, p_fingerprint
    )
    ON CONFLICT DO NOTHING
    RETURNING id INTO v_incident_id;

    IF v_incident_id IS NULL THEN
        SELECT i.id INTO v_incident_id
        FROM public.incidents AS i
        WHERE i.device_id = p_device_id
          AND i.owner_id = p_owner_id
          AND (i.idempotency_key = p_idempotency_key OR i.local_incident_id = p_local_incident_id)
        LIMIT 1;

        IF v_incident_id IS NOT NULL THEN
            RETURN QUERY SELECT v_incident_id, TRUE;
            RETURN;
        END IF;

        RAISE EXCEPTION 'INCIDENT_INSERT_CONFLICT_UNRESOLVED' USING ERRCODE = '23505';
    END IF;

    -- Persist detailed 5-minute snapshot in the same transaction
    INSERT INTO public.incident_snapshots (
        incident_id, owner_id, device_id, window_seconds, sample_count,
        cpu_peak, memory_peak, disk_peak, duration_seconds,
        telemetry_series, relationship_map, detection_context
    )
    VALUES (
        v_incident_id, p_owner_id, p_device_id, p_window_seconds, p_sample_count,
        p_cpu_peak, p_memory_peak, p_disk_peak, p_duration_seconds,
        COALESCE(p_telemetry_series, '[]'::jsonb),
        COALESCE(p_relationship_map, '{}'::jsonb),
        COALESCE(p_detection_context, '{}'::jsonb)
    )
    ON CONFLICT (incident_id) DO NOTHING;

    -- Persist ordered timeline events in the same transaction
    IF p_events IS NOT NULL AND pg_catalog.jsonb_typeof(p_events) = 'array' THEN
        FOR v_ev IN SELECT * FROM pg_catalog.jsonb_array_elements(p_events)
        LOOP
            EXIT WHEN v_idx >= 100;
            v_sev := pg_catalog.upper(COALESCE(v_ev->>'severity', 'INFO'));
            IF v_sev NOT IN ('INFO', 'WARN', 'CRITICAL') THEN
                v_sev := 'INFO';
            END IF;

            INSERT INTO public.incident_events (
                incident_id, owner_id, device_id, event_order,
                offset_seconds, event_time, category, severity, message
            )
            VALUES (
                v_incident_id,
                p_owner_id,
                p_device_id,
                v_idx,
                COALESCE((v_ev->>'offset')::INTEGER, 0),
                pg_catalog.left(COALESCE(v_ev->>'timestamp', '00:00:00'), 32),
                pg_catalog.left(COALESCE(v_ev->>'category', 'SYSTEM'), 64),
                v_sev,
                pg_catalog.left(COALESCE(v_ev->>'event', ''), 1000)
            )
            ON CONFLICT (incident_id, event_order) DO NOTHING;

            v_idx := v_idx + 1;
        END LOOP;
    END IF;

    RETURN QUERY SELECT v_incident_id, FALSE;
END;
$$;

-- 6. Bounded cloud retention cleanup (telemetry batches + age/count-capped incidents & snapshots)
CREATE OR REPLACE FUNCTION public.purge_expired_cloud_telemetry(
    p_owner_id UUID DEFAULT NULL,
    p_fallback_retention_days INTEGER DEFAULT 14,
    p_fallback_incident_retention_days INTEGER DEFAULT 90,
    p_fallback_max_incidents_per_device INTEGER DEFAULT 250
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_deleted_batches INTEGER := 0;
    v_deleted_incidents_age INTEGER := 0;
    v_deleted_incidents_cap INTEGER := 0;
    v_deleted_codes INTEGER := 0;
BEGIN
    -- 1. Purge expired aggregated telemetry batches
    WITH deleted_batches AS (
        DELETE FROM public.telemetry_batches AS tb
        USING public.profiles AS p
        WHERE tb.owner_id = p.id
          AND (p_owner_id IS NULL OR tb.owner_id = p_owner_id)
          AND tb.window_end < pg_catalog.now()
              - pg_catalog.make_interval(days => COALESCE(p.retention_days, p_fallback_retention_days))
        RETURNING 1
    )
    SELECT pg_catalog.count(*)::INTEGER INTO v_deleted_batches FROM deleted_batches;

    -- 2. Purge incidents (and cascaded incident_events + incident_snapshots) older than incident_retention_days
    WITH deleted_old_incidents AS (
        DELETE FROM public.incidents AS i
        USING public.profiles AS p
        WHERE i.owner_id = p.id
          AND (p_owner_id IS NULL OR i.owner_id = p_owner_id)
          AND i.occurred_at < pg_catalog.now()
              - pg_catalog.make_interval(days => COALESCE(p.incident_retention_days, p_fallback_incident_retention_days))
        RETURNING 1
    )
    SELECT pg_catalog.count(*)::INTEGER INTO v_deleted_incidents_age FROM deleted_old_incidents;

    -- 3. Enforce bounded per-device incident count cap (preserves newest incidents + snapshots)
    WITH ranked_incidents AS (
        SELECT
            i.id,
            pg_catalog.row_number() OVER (PARTITION BY i.device_id ORDER BY i.occurred_at DESC, i.received_at DESC) AS rn,
            COALESCE(p.max_incidents_per_device, p_fallback_max_incidents_per_device) AS max_allowed
        FROM public.incidents AS i
        JOIN public.profiles AS p ON p.id = i.owner_id
        WHERE p_owner_id IS NULL OR i.owner_id = p_owner_id
    ),
    deleted_overflow AS (
        DELETE FROM public.incidents AS i
        USING ranked_incidents AS r
        WHERE i.id = r.id
          AND r.rn > r.max_allowed
        RETURNING 1
    )
    SELECT pg_catalog.count(*)::INTEGER INTO v_deleted_incidents_cap FROM deleted_overflow;

    -- 4. Purge expired/stale pairing codes older than 24 hours
    WITH deleted_codes AS (
        DELETE FROM public.pairing_codes AS pc
        WHERE pc.expires_at < pg_catalog.now() - INTERVAL '24 hours'
          AND (p_owner_id IS NULL OR pc.owner_id = p_owner_id)
        RETURNING 1
    )
    SELECT pg_catalog.count(*)::INTEGER INTO v_deleted_codes FROM deleted_codes;

    RETURN pg_catalog.jsonb_build_object(
        'purged_telemetry_batches', v_deleted_batches,
        'purged_incidents', v_deleted_incidents_age + v_deleted_incidents_cap,
        'purged_incidents_by_age', v_deleted_incidents_age,
        'purged_incidents_by_cap', v_deleted_incidents_cap,
        'purged_pairing_codes', v_deleted_codes
    );
END;
$$;
