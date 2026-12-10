# Digital Black Box — Phase 6A Subscription Architecture, Capacity Planning & Migration Runbook

> **Status**: Prepared locally on `saas-v1`. **Do NOT execute SQL migrations against live Supabase or deploy publicly until explicitly approved.** Real payment processing (Phase 6B) is intentionally excluded.

---

## 1. Configurable Plan Catalog (Default INR Tiers)

All prices, device limits, retention windows, and feature flags are configurable via `public.subscription_plans` (once migrated) and/or `SUBSCRIPTION_PLANS_JSON` environment overrides.

| Plan Code | Monthly Price | Active Devices | Telemetry History | Incident Retention | Cloud Time Machine | PDF & JSON Reports | Fleet Analytics | Closed Beta Availability |
|---|---|---|---|---|---|---|---|---|
| `FREE` | ₹0/month | 1 | 3 days | 14 days (max 50/dev) | Locked (summaries only) | Locked | Locked | Free Tier |
| `PRO` | ₹299/month | 5 | 14 days | 90 days (max 250/dev) | **Enabled** | **Enabled** | Locked | Coming Soon (existing beta grandfathered) |
| `BUSINESS` | ₹999/month | 20 | 30 days | 180 days (max 500/dev) | **Enabled** | **Enabled** | **Enabled** | Coming Soon |

### Non-Destructive Downgrade Policy
- Moving an account to a lower tier (or transitioning to `PAST_DUE` / `CANCELED`) **never silently deletes** existing devices, telemetry batches, or incident snapshots.
- If `active_devices > max_active_devices`, existing active devices remain visible, can rotate credentials, and can be manually revoked, while **new device enrollments are rejected (`403 DEVICE_QUOTA_EXCEEDED`)** at both Flask and Supabase RPC/Edge Function layers until usage is back within quota.
- Viewable telemetry history narrows to the plan's retention window (`3d` / `14d` / `30d`), while older rows remain untouched until explicitly purged or upgraded.

---

## 2. Supabase Storage, Ingestion & Hosting Capacity Planning

### A. Per-Device Storage & Ingestion Math (Actual Phase 2–5 Schema)
Assumptions grounded in actual Digital Black Box agent behavior:
- **Telemetry upload cadence**: 1 aggregated batch per minute (`1,440` rows/day if online 24/7; `~480` rows/day for an 8-hour workday laptop).
- **Row footprint (`public.telemetry_batches` + B-tree indexes + TOAST/heap overhead)**: `~620 bytes/row`.
- **Incident bundle (`incidents` + `incident_events` + 5-min `incident_snapshots` JSONB + indexes)**: `~135 KB/incident` (assuming ~4 incidents/device/month).

| Plan | Retention | Batch Rows / 24x7 Device | Telemetry MB / Device | Incident MB / Device | Total MB / Device | Max Account MB (at max devices) | Edge Calls / 24x7 Device / Month |
|---|---|---|---|---|---|---|---|
| `FREE` (1 dev) | 3d tel / 14d inc | 4,320 | 2.55 MB | 0.25 MB | **~2.80 MB** | ~2.8 MB | ~43,200 |
| `PRO` (5 devs) | 14d tel / 90d inc | 20,160 | 11.92 MB | 1.58 MB | **~13.50 MB** | ~67.5 MB | ~43,200 / dev (216,000 / acct) |
| `BUSINESS` (20 devs) | 30d tel / 180d inc | 43,200 | 25.54 MB | 3.16 MB | **~28.70 MB** | ~574.0 MB | ~43,200 / dev (864,000 / acct) |

### B. Real Free-Tier Bottlenecks (Honest Capacity Limits)
**Edge Function invocations — NOT database storage — is the first free-tier limit you will hit!**

| Resource | Free-Tier Ceiling | Safe Beta Ceiling (with headroom) | Primary Bottleneck / Notes |
|---|---|---|---|
| **Supabase Free Edge Functions** | 500,000 invocations / month | **8–10 always-on 24/7 devices** *(or ~20–25 8h/day laptops)* | 1 batch/min = ~43,200 `ingest-telemetry` calls/month per 24/7 device. Increasing `BLACKBOX_SYNC_BATCH_INTERVAL` from 60s to 120s doubles device capacity if needed. |
| **Supabase Free Database** | 500 MB total (including Postgres overhead & indexes) | **~350 MB active data** (~20–25 `PRO` devices at 14d retention, or ~100 `FREE` devices at 3d retention) | Requires regular retention purging (`purge_expired_cloud_telemetry`). One single max-capacity `BUSINESS` account (20 x 24/7 devices @ 30d = ~574 MB) exceeds Supabase Free alone! |
| **Supabase Free Egress** | 5 GB / month | ~3.5 GB / month | Dashboard polls every 60s (auto-pauses in background tabs); PDF exports are ~20–40 KB each. |
| **Render Free Web Service** | 512 MB RAM, 0.1 vCPU, 15-min idle sleep, 750 hrs/mo | **~5–15 concurrent closed-beta users** | Cold starts (30–50s) are unacceptable once paying customers onboard. Gunicorn `--workers 2 --threads 4` uses ~140–220 MB RAM. |

### C. Hosting Upgrade Thresholds (Before Accepting Paid Customers)
Do **not** sell paid `PRO` or `BUSINESS` subscriptions on free-tier infrastructure:
1. **Before onboarding the first paid customer (or >8 always-on beta devices)**:
   - Upgrade **Render Web Service** to Starter (**\$7/month** ≈ ₹600/month): eliminates 15-minute cold starts and provides stable always-on TLS responsiveness.
2. **At >10 always-on devices (or >300 MB DB / >350k Edge Function calls/month)**:
   - Upgrade **Supabase** to Pro (**\$25/month** ≈ ₹2,100/month): increases DB to 8 GB, Edge Functions to 2,000,000/month, Egress to 250 GB/month, removes 7-day inactivity pause, and unlocks automated daily backups + `pg_cron` retention scheduling.
3. **Break-even math**: Combined baseline paid infrastructure (Render Starter + Supabase Pro ≈ **₹2,700/month**) breaks even at roughly **10 `PRO` subscribers** (₹2,990/month) or **3 `BUSINESS` subscribers** (₹2,997/month), excluding payment gateway fees (~2–3% in Phase 6B).

---

## 3. SQL Migration Execution, Backup & Rollback Instructions (When Approved)

### Step A — Pre-Migration Backup (Mandatory Before Any Production DDL)
1. **Supabase Free logical backup** (via Supabase Dashboard -> Database -> Backups if enabled, OR `pg_dump` using your direct connection string from a trusted workstation — never store DB passwords in `.env` or Git):
   ```powershell
   pg_dump "$env:SUPABASE_DIRECT_DB_URL" --format=custom --schema=public --no-owner --no-privileges --file="dbb_pre_phase6a_$(Get-Date -Format 'yyyyMMdd_HHmmss').dump"
   ```
2. Record baseline row counts in Supabase SQL Editor before applying migrations:
   ```sql
   SELECT
       (SELECT count(*) FROM public.profiles) AS profiles,
       (SELECT count(*) FROM public.devices) AS devices,
       (SELECT count(*) FROM public.device_credentials WHERE status = 'ACTIVE') AS active_creds,
       (SELECT count(*) FROM public.telemetry_batches) AS telemetry_batches,
       (SELECT count(*) FROM public.incidents) AS incidents,
       (SELECT count(*) FROM public.incident_snapshots) AS incident_snapshots;
   ```

### Step B — Forward Migration (Single-Transaction Safe; Apply ONLY After Explicit Approval)
Execute in exact numeric order inside **Supabase Dashboard -> SQL Editor** wrapped in `BEGIN; ... COMMIT;` (or `supabase db push`):
1. `supabase/migrations/202612110001_phase6a_subscriptions_schema.sql`
2. `supabase/migrations/202612110002_phase6a_subscriptions_rls_and_grants.sql`

### Step C — Post-Migration Verification Queries (Read-Only)
```sql
-- 1. Confirm all pre-existing Closed Beta users received BETA_GRANDFATHERED PRO access
SELECT plan_code, status, beta_grandfathered, count(*)
FROM public.user_subscriptions
GROUP BY 1, 2, 3;

-- 2. Confirm baseline Phase 2-5 counts are 100% preserved (zero rows deleted)
SELECT
    (SELECT count(*) FROM public.profiles) AS profiles,
    (SELECT count(*) FROM public.devices) AS devices,
    (SELECT count(*) FROM public.device_credentials WHERE status = 'ACTIVE') AS active_creds,
    (SELECT count(*) FROM public.telemetry_batches) AS telemetry_batches,
    (SELECT count(*) FROM public.incidents) AS incidents,
    (SELECT count(*) FROM public.incident_snapshots) AS incident_snapshots;

-- 3. Confirm RLS + FORCE RLS enabled on all 4 new subscription tables
SELECT relname, relrowsecurity, relforcerowsecurity
FROM pg_class
WHERE relnamespace = 'public'::regnamespace
  AND relname IN (
      'subscription_plans',
      'user_subscriptions',
      'subscription_entitlement_overrides',
      'subscription_audit_logs'
  );

-- 4. Confirm ZERO write grants for `anon` or `authenticated` on subscription tables
SELECT grantee, table_name, privilege_type
FROM information_schema.role_table_grants
WHERE table_schema = 'public'
  AND table_name IN (
      'subscription_plans',
      'user_subscriptions',
      'subscription_entitlement_overrides',
      'subscription_audit_logs'
  )
  AND grantee IN ('anon', 'authenticated')
ORDER BY table_name, grantee, privilege_type;
```

### Step D — Edge Function Deployment (After SQL Verification Succeeds)
Deploy only the two updated Edge Functions while preserving `supabase/config.toml` JWT settings (`device-manage`: `verify_jwt = true`, `pair-device`: `verify_jwt = false`):
```powershell
supabase functions deploy device-manage
supabase functions deploy pair-device --no-verify-jwt
```
*(No changes are required to `ingest-telemetry`.)*

### Step E — Render Runtime Mode Transition
- Keep `PUBLIC_SIGNUP_ENABLED=false` and `BILLING_ENFORCEMENT_MODE=beta_grandfather` during Closed Beta (note: once `subscription_plans` exists in Supabase, missing `user_subscriptions` rows fail closed to `FREE` automatically while existing `BETA_GRANDFATHERED` rows keep full `PRO` beta access).
- Switch `BILLING_ENFORCEMENT_MODE=enforce` only when ready to disable pre-migration fallback permanently.

### Safe Rollback Procedure (Single Transaction — Preserves All Phase 2–5 Customer Data)
If Phase 6A SQL changes ever need to be rolled back:
1. Roll back Edge Functions (`device-manage`, `pair-device`) to the pre-Phase-6A commit and keep `BILLING_ENFORCEMENT_MODE=beta_grandfather` on Render.
2. Execute the following rollback transaction in Supabase SQL Editor (zero Phase 2–5 accounts, devices, credentials, telemetry, or incident rows are touched):
   ```sql
   BEGIN;

   -- 1. Restore Phase 2 RLS policies on telemetry_batches and incident_snapshots
   DROP POLICY IF EXISTS telemetry_batches_select_own ON public.telemetry_batches;
   CREATE POLICY telemetry_batches_select_own ON public.telemetry_batches
       FOR SELECT TO authenticated
       USING (owner_id = auth.uid());

   DROP POLICY IF EXISTS incident_snapshots_select_own ON public.incident_snapshots;
   CREATE POLICY incident_snapshots_select_own ON public.incident_snapshots
       FOR SELECT TO authenticated
       USING (owner_id = auth.uid());

   -- 2. Restore Phase 2 profiles UPDATE column grant
   GRANT UPDATE (display_name, retention_days, incident_retention_days, updated_at)
       ON TABLE public.profiles TO authenticated;

   -- 3. Restore Phase 2 handle_new_auth_user() and atomic_pair_device()
   --    (paste exact function bodies from supabase/migrations/202612100001_phase2_schema.sql
   --     and re-apply REVOKE ALL ... / GRANT EXECUTE ON FUNCTION public.atomic_pair_device(...) TO service_role;)

   -- 4. Drop Phase 6A helper functions and subscription tables
   DROP FUNCTION IF EXISTS public.current_user_telemetry_retention_days();
   DROP FUNCTION IF EXISTS public.current_user_has_time_machine();
   DROP FUNCTION IF EXISTS public.set_user_subscription_admin(UUID, TEXT, TEXT, BOOLEAN, TEXT, TEXT, TEXT, TEXT);
   DROP FUNCTION IF EXISTS public.get_effective_entitlements(UUID);
   DROP TABLE IF EXISTS public.subscription_audit_logs;
   DROP TABLE IF EXISTS public.subscription_entitlement_overrides;
   DROP TABLE IF EXISTS public.user_subscriptions;
   DROP TABLE IF EXISTS public.subscription_plans;
   DROP FUNCTION IF EXISTS public.prevent_subscription_audit_update();

   COMMIT;
   ```

---

## 4. Remaining Live Integration Tests (Run ONLY After SQL Migration Approval)

Once Phase 6A SQL migrations and updated Edge Functions are explicitly approved and deployed to Supabase:
1. **RLS Direct-Tamper Test (Live)**: Attempt `PATCH /rest/v1/user_subscriptions` and `INSERT /rest/v1/subscription_entitlement_overrides` using an authenticated user's JWT -> must return HTTP `401`/`403` (PostgreSQL permission denied).
2. **Cross-Tenant Subscription Isolation Test (Live)**: Account B queries `GET /rest/v1/user_subscriptions?owner_id=eq.<account_a_uuid>` and `subscription_audit_logs` -> must return `[]` (`0` rows).
3. **Concurrent Device Pairing Race Test (Live Disposable Account)**: Assign a disposable test account to `FREE` (`max_active_devices = 1`), issue 2 valid pairing codes (or race 2 parallel `pair-device` requests with distinct `agent_device_id`s) -> assert strictly **1 succeeds (`201`)** and **1 fails (`403 DEVICE_QUOTA_EXCEEDED`)**, with total `ACTIVE` devices strictly `== 1`, then revoke & clean up the disposable device.
4. **FREE vs PRO Feature Gate Live Check**: Verify a disposable `FREE` account receives `403 FEATURE_LOCKED` on `/api/cloud/incidents/<id>/report.pdf` and `/report.json`, clamped `3d` telemetry range, and preserved basic incident summary, while existing `BETA_GRANDFATHERED` beta account retains full access.
