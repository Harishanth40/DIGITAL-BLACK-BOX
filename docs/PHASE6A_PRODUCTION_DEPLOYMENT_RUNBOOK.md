# Digital Black Box — Phase 6A Production Deployment & Rollback Runbook

> **Deployment Gate**: Do **NOT** execute against production Supabase, deploy Edge Functions, push to GitHub, or trigger Render until explicitly approved. Public registration (`PUBLIC_SIGNUP_ENABLED=false`) and real payment collection remain **disabled** throughout Phase 6A.

---

## 1. Pre-Deployment Security & Compatibility Readiness Summary

| Area | Verification Status | Details |
|---|---|---|
| **Offline & Mocked Automated Suite** | **PASS (86/86)** | Zero failures, zero errors, zero `ResourceWarning`s. Includes Node.js live click-handler test (`cloud_core.js` + `cloud_billing.js`), PowerShell `run_agent.ps1` session env-isolation test, fail-closed entitlement outage tests, and SQL/RLS static guards. |
| **Live Staging Database & Edge Function Suite** | **PASS (4/4)** | Verified end-to-end on real staging PostgreSQL + PostgREST + Edge Functions (`dxmzehfxadzetlhwidoc`): Beta grandfathering & RLS isolation, direct PostgREST bypass blocking (`profiles.retention_days`, 3d `telemetry_batches`, `incident_snapshots` Time Machine lock), real 3-thread concurrent pairing quota race, and non-destructive downgrade -> upgrade visibility restoration. |
| **PostgreSQL Runtime Fixes Included** | **VERIFIED** | `GREATEST/LEAST` native SQL grammar expressions in `current_user_telemetry_retention_days()` (fixes `42883` / HTTP 404) and `#variable_conflict use_column` in `set_user_subscription_admin()` (fixes `42702` / HTTP 400). |
| **Zero-Downtime Backward Compatibility** | **VERIFIED** | Existing production accounts are backfilled into `PRO / BETA_GRANDFATHERED` (5 active devices, 14d telemetry, Cloud Time Machine enabled). Existing Phase 5 Flask web app, Phase 2–5 tables, and paired Windows Agent `v2.1.1` installations (`ingest-telemetry` untouched; `atomic_pair_device` signature unchanged) continue operating seamlessly across every deployment step. |
| **Closed Beta & Payment Safeguards** | **VERIFIED** | `PUBLIC_SIGNUP_ENABLED=false` and `BILLING_ENFORCEMENT_MODE=beta_grandfather` in `render.yaml`, `Dockerfile`, and `.env.example`. All `/cloud/billing` previews are strictly read-only mock simulations (`payments_enabled: false`). |
| **Git Secret & Artifact Audit** | **PASS (0 hits)** | Zero JWTs, service-role keys, publishable keys, DB passwords, device secrets, `.env`, SQLite DBs, PDFs, or `staging_*.sql` / `prod_*.sql` scripts staged or tracked. |

---

## 2. Supabase Free Plan Production Backup Procedure (Mandatory Before Step 3)

Supabase Free Plan does **not** provide automated Point-in-Time Recovery (PITR) or automatic downloadable dashboard snapshots. Complete **both** a logical backup and a baseline row-count capture before running any DDL.

### Option A — Logical Schema + Data Dump via Supabase CLI (Recommended)
1. In Supabase Dashboard -> **Project Settings -> Database -> Connect**, copy the **Session Pooler** URI (IPv4 compatible on Windows) into a temporary PowerShell variable (never save it in `.env` or Git):
   ```powershell
   $env:PROD_DB_URL = "postgresql://postgres.<PRODUCTION_PROJECT_REF>:<URL_ENCODED_DB_PASSWORD>@aws-0-ap-south-1.pooler.supabase.com:5432/postgres"
   $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
   npx supabase db dump --db-url $env:PROD_DB_URL --schema public -f "prod_pre_phase6a_schema_$stamp.sql"
   npx supabase db dump --db-url $env:PROD_DB_URL --schema public --data-only --use-copy -f "prod_pre_phase6a_data_$stamp.sql"
   Remove-Item Env:PROD_DB_URL -ErrorAction SilentlyContinue
   ```
   *(All `prod_*.sql` files are automatically excluded by `.gitignore`. Move the backup files to an encrypted offline backup folder outside the repo after verification.)*

### Option B — Supabase SQL Editor Read-Only Export (Zero Local CLI Dependency)
If `npx supabase db dump` cannot connect over local network/IPv6:
1. Run **Query 0** in local `prod_phase6a_verify.sql` inside the production SQL Editor and save the exact row counts (`profiles`, `devices`, `active_devices`, `active_creds`, `telemetry_batches`, `incidents`, `incident_events`, `incident_snapshots`).
2. Export CSV/JSON snapshots via SQL Editor (`Download CSV`) for key metadata tables (`profiles`, `devices`, `incidents`, `incident_events`) into a private local backup folder outside the workspace. *(Never export `device_credentials.secret_hash` or `pairing_codes.code_hash` to shared locations.)*

---

## 3. Zero-Downtime Production Deployment Sequence

Execute strictly in this order so no live request ever sees a broken schema or mismatched RPC:

### Phase 1 — Database Migration (Single Transaction)
1. Open Production Supabase Dashboard (`<PRODUCTION_PROJECT_REF>`) -> **SQL Editor**.
2. Run **Query 0** of local `prod_phase6a_verify.sql` and record baseline counts.
3. Paste and run local `prod_phase6a_deploy.sql` (wrapped in `BEGIN; ... COMMIT;` + `NOTIFY pgrst, 'reload schema';`). Any error rolls back atomically with zero partial state.
4. Run **Queries 0–10** of local `prod_phase6a_verify.sql` and confirm:
   - Query 0 counts match pre-migration counts **100%** (zero rows deleted).
   - Query 1: **14** tables with `rls_enabled = true` and `rls_forced = true`.
   - Query 2: `anon` table grants = **0 rows**.
   - Query 3: `authenticated` has `SELECT`-only on `subscription_*` tables (no `external_*` IDs), `UPDATE` only on `profiles(display_name, updated_at)` and `devices(label, updated_at)`.
   - Query 4: `service_role` has ONLY `INSERT, SELECT` on `subscription_audit_logs`.
   - Query 5: All **14** functions show `config = {search_path=}` and `anon_exec = false`.
   - Query 8: **100%** of pre-existing accounts show `PRO / BETA_GRANDFATHERED / true`, and `profiles_missing_subscription = 0`.
   - Query 10: Existing active devices (e.g., `Primary-Laptop`) remain `ACTIVE` with intact `last_seen_at`.

### Phase 2 — Edge Function Deployment (Production Ref Only)
Deploy only the two updated Edge Functions (`ingest-telemetry` is unchanged, preserving uninterrupted Windows Agent `v2.1.1` uploads):
```powershell
npx supabase functions deploy device-manage --project-ref <PRODUCTION_PROJECT_REF>
npx supabase functions deploy pair-device --project-ref <PRODUCTION_PROJECT_REF> --no-verify-jwt
```
Confirm in Supabase Dashboard -> **Edge Functions**:
- `device-manage`: `Verify JWT = ON`
- `pair-device`: `Verify JWT = OFF`
- `ingest-telemetry`: `Verify JWT = OFF` (untouched)

### Phase 3 — Git Commit, Push (`saas-v1`), and Manual Render Deploy
1. Verify `git status --short` contains **zero** `.env`, `*.db`, `*.pdf`, `device_credentials.json`, `staging_*.sql`, `prod_*.sql`, or `*_deploy_review.sql` files.
2. Commit Phase 6A changes on `saas-v1` and push to GitHub.
3. In Render Dashboard (`digital-black-box-cloud`), confirm environment variables before deploying:
   - `APP_MODE=cloud_public`
   - `PUBLIC_SIGNUP_ENABLED=false`
   - `BILLING_ENFORCEMENT_MODE=beta_grandfather`
   - `FORCE_HTTPS=1`, `TRUST_PROXY_COUNT=1`, `FLASK_DEBUG=0`, `BLACKBOX_CLOUD_SYNC_ENABLED=0`
   - Existing `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, `APP_BASE_URL`, `FLASK_SECRET_KEY` remain untouched.
4. Trigger **Manual Deploy -> Deploy latest commit** (`autoDeploy` is `false` in `render.yaml`).

---

## 4. Post-Deployment Read-Only Production Smoke Tests

Run these non-destructive checks after Render reports **Live**:
1. **Health & Closed Beta Gate**:
   - `GET https://digital-black-box-cloud.onrender.com/healthz` -> HTTP `200`, `{"status":"ok","mode":"cloud_public"}`.
   - `GET /auth/register` -> displays **Closed Beta** notice; `POST /auth/register` -> rejected (`403`).
   - `GET /pricing` -> renders `FREE` (₹0), `PRO` (₹299, Coming Soon), `BUSINESS` (₹999, Coming Soon) with dark forensic theme.
2. **Authenticated Operator Verification (Existing Beta Account)**:
   - Sign in at `/auth/login` -> confirm `/cloud` Fleet Overview, `/cloud/devices` (`Primary-Laptop` online/synced), `/cloud/monitoring` charts, and `/cloud/incidents` load cleanly.
   - Open an existing incident investigation page -> confirm 5-minute Cloud Time Machine playback, PDF report download, and JSON report download continue working (`PRO / BETA_GRANDFATHERED`).
   - Open `/cloud/billing` (hard refresh `Ctrl+F5`) -> confirm `PRO`, `BETA_GRANDFATHERED`, `MOCK BILLING PREVIEW` banner, `BETA_GRANDFATHER_BACKFILL` audit entry, and click **Preview Free**, **Preview Pro**, and **Preview Business** confirming crisp text wrapping, zero page reload, and unchanged subscription state.
3. **Windows Agent `v2.1.1` Continuity**:
   - Verify `Primary-Laptop` continues uploading 1-minute telemetry batches cleanly (`last_seen_at` advances in `/cloud/devices` without re-pairing or restarting).

---

## 5. Non-Destructive Rollback Procedure (Zero Customer Data Loss)

If any issue arises at any point after deployment:
1. **Render Rollback**: In Render Dashboard -> **Events**, click **Rollback** to the prior pre-Phase-6A deploy (keeping `PUBLIC_SIGNUP_ENABLED=false`).
2. **Edge Function Rollback**: Checkout pre-Phase-6A commit for `supabase/functions/` and re-deploy `device-manage` and `pair-device` to `<PRODUCTION_PROJECT_REF>`.
3. **Database Rollback (Optional — only if SQL rollback is needed)**:
   - Run local `prod_phase6a_rollback.sql` inside Production Supabase SQL Editor (`BEGIN; ... COMMIT;` + `NOTIFY pgrst, 'reload schema';`).
   - Restores exact Phase 2 RLS policies, `profiles` UPDATE grants, verbatim Phase 2 `handle_new_auth_user()` and `atomic_pair_device()`, and drops ONLY the 4 Phase 6A tables and Phase 6A helpers.
   - **Zero** Phase 2–5 `profiles`, `devices`, `device_credentials`, `telemetry_batches`, `incidents`, `incident_events`, or `incident_snapshots` rows are modified or deleted.
