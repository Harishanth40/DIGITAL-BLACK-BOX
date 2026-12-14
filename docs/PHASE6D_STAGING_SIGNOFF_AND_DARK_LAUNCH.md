# Digital Black Box — Phase 6D Final Staging Sign-Off & Production Dark-Launch Runbook

> **SIGN-OFF STATUS**: **STAGING COMPLETE & SIGNED OFF** (all verifiable hosted staging checks on `dxmzehfxadzetlhwidoc` passed, including 6/6 hosted migration parity checks for `0013`–`0015`).
> **PRODUCTION GUARD**: Production Supabase (`rvsehwtcjzdokivkwzti`), Render (`https://digital-black-box-cloud.onrender.com`), `.env`, and existing `Primary-Laptop` credentials remain untouched until explicit operator execution approval. **Live payments (`RAZORPAY_LIVE_MODE_ENABLED=false`, `allow_live_mode_activation=FALSE`) and public registration (`PUBLIC_SIGNUP_ENABLED=false`) remain DISABLED throughout dark launch.**

---

## 1. Final Phase 6D Staging Sign-Off Record (`dxmzehfxadzetlhwidoc`)

Verified on branch `phase6d-production-launch` (hardening baseline commit `f5c36c8` + legal page drafts & runbook closure).

| Area | Verification Environment | Status | Evidence Summary |
| :--- | :--- | :--- | :--- |
| **Offline Python Suite (`unittest`)** | Local (`APP_MODE` default & `cloud_public; FORCE_HTTPS=1`) | **PASS (122/122)** | Phases 1–6D, public/private route isolation, CSRF, CSP, checkout, refunds, disputes, legal templates |
| **Edge Functions & Frontend** | Local (`deno check`, `deno test`, `node --test`) | **PASS (64/64)** | `11/11` Deno type checks, `26/26` Deno billing/retry security tests, `27/27` Node key/Razorpay/frontend tests |
| **Local Real PostgreSQL 19.0 (`PGlite`)** | Local PG19 engine | **PASS (35/35)** | Full schema `0001`–`0015` (`6/6`), Phase 6D refund/dispute/mode isolation (`11/11`), Phase 6C lifecycle (`14/14`), staging SQL wrappers & parity (`4/4`) |
| **Staging Backup & Restore** | Hosted `dxmzehfxadzetlhwidoc` + local restore | **PASS** | Logical PostgreSQL dump taken and local restore verified before applying migrations |
| **Staging Migrations (`0008`–`0015`)** | Hosted `dxmzehfxadzetlhwidoc` | **PASS (12/12)** | Applied atomically; `billing_runtime_config = (staging, test=true, live=false, kill_switch=false)`; **all 6 hosted parity checks for `0013`–`0015` (`MIG_0013A`–`MIG_0013D`, `MIG_0014`, `MIG_0015`) confirmed PASS** |
| **Staging Edge Functions & Auth** | Hosted `dxmzehfxadzetlhwidoc` | **PASS** | `billing-checkout`, `billing-lifecycle`, `razorpay-webhook` deployed (`--no-verify-jwt`); opaque `sb_secret_` (`phase6b_staging`) & ECC P-256 JWT auth verified |
| **Razorpay Test Webhook Subscription** | Hosted Razorpay Test Mode | **PASS** | Updated to **20 active events**, including `refund.created`, `refund.processed`, `refund.failed`, `payment.refunded`, and all 6 `payment.dispute.*` events |
| **Checkout, Activation & Reconciliation** | Hosted `dxmzehfxadzetlhwidoc` + Razorpay Test Mode | **PASS** | `paytest-staging-c@example.com` activated `PRO / ACTIVE` (`pay_UBbPIq6WHYkJsx`, `29900` paise INR); reconciliation confirmed `ACTIVE`; zero duplicate payment IDs |
| **Emergency Checkout Kill Switch** | Hosted `dxmzehfxadzetlhwidoc` | **PASS** | `service_role` confirmed strictly `SELECT`-only on `billing_runtime_config` (`PATCH` rejected HTTP `403`); operator SQL Editor toggle blocked `NEW_CHECKOUT` (`BILLING_CHECKOUT_PAUSED` / `503`) while allowing `LIFECYCLE` / `reconcile_subscription` (`200`); restored cleanly to `FALSE` |
| **Partial Refund & Authoritative API Recovery** | Hosted `dxmzehfxadzetlhwidoc` + Razorpay Test API | **PASS** | `rfnd_UBr9Jttpb2kxQM` (`10000` paise on `pay_UBbPIq6WHYkJsx`) verified GET-only via Razorpay API & processed via `public.apply_razorpay_refund_event` + replay -> 1 `PROCESSED` row, `PARTIALLY_REFUNDED` (`10000`), `PRO` remained `ACTIVE`, zero duplicates |
| **Full Refund, Live Webhook & Auto-Cancellation** | Hosted `dxmzehfxadzetlhwidoc` + Razorpay Test Mode | **PASS** | Remaining ₹199 (`19900` paise) refunded -> live `refund.processed` webhook marked `REFUNDED` (`29900`, zero double-counting), non-destructive downgrade to `FREE / EXPIRED`, Razorpay test subscription automatically canceled, devices & financial audit logs preserved |
| **Staging Cleanup & Account Restoration** | Hosted `dxmzehfxadzetlhwidoc` | **PASS** | `beta-staging-a` = `PRO / BETA_GRANDFATHERED`, `free-staging-b` = `FREE / ACTIVE`, `paytest-staging-c` = `FREE / ACTIVE`; zero active test subscriptions; immutable financial audit records preserved |
| **Hosted Chargeback Disputes** | Local PG19/Deno **PASS**; Hosted Razorpay Test Mode **LIMITED** | **DOCUMENTED LIMITATION** | See Section 2 below |

---

## 2. Hosted Dispute Verification Limitations (Accurate Disclosure)

- **Limitation**: Razorpay's standard **Test Mode** does **not** expose a merchant self-service REST endpoint or Dashboard button to create synthetic dispute objects (`disp_*`) on arbitrary test payments.
- **Why Forged Hosted Injection Is Blocked by Design**: `razorpay-webhook/index.ts` intentionally refuses to trust unverified webhook payloads and performs an authoritative callback `GET https://api.razorpay.com/v1/disputes/:id`. Any locally constructed dispute webhook without a real Razorpay `disp_*` object fails closed at Razorpay API verification.
- **What Is Verified**:
  - **Local PostgreSQL 19.0 (`PGlite`)**: All 6 dispute lifecycle states (`OPEN`, `UNDER_REVIEW`, `ACTION_REQUIRED`, `WON`, `LOST`, `CLOSED`), monotonic terminal `WON`/`LOST` protection, Historical Payment Guard, non-destructive `FREE` / `BETA_GRANDFATHERED` downgrade on `LOST`, late recurring charge rejection, and zero data deletion.
  - **Deno & Node Security Suites**: `X-Razorpay-Signature` HMAC verification, `verifyRazorpayDisputeWithApi`, cross-mode blocking, and `cancelVerifiedSuperseded` cancellation guard.
  - **Hosted Staging Deployment**: `public.payment_disputes` (`ENABLE + FORCE RLS`, own-row `SELECT` for `authenticated`, zero `anon` privileges, no `DELETE`/`TRUNCATE` for `service_role`), `apply_razorpay_dispute_event` RPC, and all 6 `payment.dispute.*` webhook events subscribed in Razorpay Test Mode.
- **Operational Mitigation**: Dispute revocation reuses the exact signature verification, mode isolation, advisory locking, Historical Payment Guard, and `cancelVerifiedSuperseded` pipeline verified live on staging for refunds and cancellations. Operators must inspect `payment_webhook_events` and `payment_disputes` on the first real dispute (or request a Razorpay Support sandbox dispute fixture if needed).

---

## 3. Production Dark-Launch Artifacts (Local Gitignored SQL)

All generated `prod_*.sql` scripts are automatically excluded by `.gitignore` (`prod_*.sql`) and have been validated against a simulated Phase 6A production database on **local PostgreSQL 19.0 (`PGlite`)**:

1. **`prod_phase6d_parity_check.sql`** (read-only, zero mutations):
   - Inspects Phase 2 (`202612100001`–`0002`), Phase 6A (`202612110001`–`0002`), Phase 6B (`202612120001`–`0003`), Phase 6C (`202612120004`–`0007`), and Phase 6D (`202612120008`–`0015`, including all 4 functions of `0013`, `0014` RPC revocation, `0015` expiry mode isolation, `ON DELETE RESTRICT`, `FORCE RLS`, and `service_role` SELECT-only on `billing_runtime_config`).
   - Also outputs a second result set with baseline operational row counts (`profiles`, `devices`, `active_devices`, `beta_grandfathered_subs`, `telemetry_batches`, `incidents`, `incident_snapshots`, `subscription_audit_logs`) so pre- and post-migration counts can be compared 1-to-1.
2. **`prod_phase6d_apply_0001_0015.sql`** (apply-only-missing-migrations atomic transaction):
   - Designed strictly for a verified Phase 6A production database (`rvsehwtcjzdokivkwzti`) where `prod_phase6d_parity_check.sql` shows `PHASE2` + `PHASE6A` = `PASS` and `MIG_6B_0001` through `MIG_6D_0015` = `MISSING`.
   - Built-in preflight safety guards inside `BEGIN; ... COMMIT;`:
     - Aborts if Phase 6A (`public.subscription_plans` / `public.user_subscriptions`) is absent.
     - Aborts if `public.billing_runtime_config` already exists with `environment_name <> 'production'` (never runs against staging!).
     - Aborts if Phase 6B–6D billing tables (`payment_transactions`, `payment_refunds`, `payment_disputes`) already exist (prevents blind re-execution or partial drift — inspect parity check first!).
   - Applies migrations `202612120001` through `202612120015` verbatim in exact numerical order, asserts post-migration `billing_runtime_config = ('production', FALSE, FALSE, FALSE)` and `razorpay_test_plan_id IS NULL AND razorpay_live_plan_id IS NULL`, and executes `NOTIFY pgrst, 'reload schema';`.

---

## 4. Exact Production Dark-Launch Deployment Sequence (`rvsehwtcjzdokivkwzti` + Render)

> **DO NOT EXECUTE WITHOUT EXPLICIT OPERATOR APPROVAL.** Live payments and public signup stay **OFF** in every step below.

### Step 1 — Production Database Backup & Local Restore Verification (Mandatory)
1. In **Production Supabase Dashboard (`rvsehwtcjzdokivkwzti`) -> Project Settings -> Database -> Connect**, copy the **Session Pooler** URI (IPv4 compatible on Windows) into a temporary PowerShell session variable (never save in `.env` or Git):
   ```powershell
   $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
   $backupDir = Join-Path $env:USERPROFILE "DigitalBlackBox_Backups\prod_pre_phase6d_$stamp"
   New-Item -ItemType Directory -Force -Path $backupDir | Out-Null

   # Enter Session Pooler URI securely without echoing to terminal history:
   $secUri = Read-Host "Paste PRODUCTION Session Pooler URI (rvsehwtcjzdokivkwzti)" -AsSecureString
   $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secUri)
   $env:PROD_DB_URL = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
   [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)

   npx supabase db dump --db-url $env:PROD_DB_URL --schema public -f (Join-Path $backupDir "prod_schema_$stamp.sql")
   npx supabase db dump --db-url $env:PROD_DB_URL --schema public --data-only --use-copy -f (Join-Path $backupDir "prod_data_$stamp.sql")
   Remove-Item Env:PROD_DB_URL -ErrorAction SilentlyContinue
   ```
2. **Verify Backup Restore Locally** before touching production:
   - Confirm both `prod_schema_<stamp>.sql` and `prod_data_<stamp>.sql` are non-empty and free of dump errors.
   - Restore them into an isolated local PostgreSQL instance (or local Docker `postgres:15`/`16` container / `PGlite` inspection) and verify that `profiles`, `devices` (`Primary-Laptop`), `incidents`, `incident_snapshots`, and `user_subscriptions` restore cleanly with matching row counts.
   - *(Fallback if local network blocks pooler IPv4: capture exact baseline counts from Step 2 and download CSV exports of `profiles`, `devices`, `incidents`, `incident_events`, `user_subscriptions`, and `subscription_audit_logs` via SQL Editor into `$backupDir`. Never export `device_credentials.secret_hash` to shared locations.)*

### Step 2 — Read-Only Production Migration Parity Inspection
1. Open **Production Supabase SQL Editor (`rvsehwtcjzdokivkwzti`)**.
2. Run local gitignored **`prod_phase6d_parity_check.sql`** (read-only, zero mutations).
3. Record the baseline counts and confirm:
   - `PHASE2_SCHEMA_AND_RLS` = `PASS`
   - `PHASE6A_SUBSCRIPTIONS` = `PASS`
   - `MIG_6B_0001` through `MIG_6D_0015` = `MISSING` *(if ANY `6B`/`6C`/`6D` migration unexpectedly reports `PASS`, STOP and generate a targeted delta script covering ONLY the missing migrations!).*

### Step 3 — Apply Missing Migrations (`202612120001`–`202612120015`) Atomically
1. Only after Step 1 backup/restore verification AND Step 2 confirms `202612120001`–`0015` are missing:
2. Paste and execute local gitignored **`prod_phase6d_apply_0001_0015.sql`** in the **`rvsehwtcjzdokivkwzti`** SQL Editor (single `BEGIN; ... COMMIT;` transaction).
3. Re-run **`prod_phase6d_parity_check.sql`** and confirm:
   - **100% of parity checks return `PASS` (21/21)**.
   - `billing_runtime_config` = `('production', allow_test_mode_activation=FALSE, allow_live_mode_activation=FALSE, emergency_checkout_kill_switch=FALSE)`.
   - `subscription_plans.razorpay_test_plan_id` and `razorpay_live_plan_id` are `NULL` for every plan.
   - Pre- and post-migration baseline row counts (`profiles`, `devices`, `active_devices`, `beta_grandfathered_subs`, `telemetry_batches`, `incidents`, `incident_snapshots`) match **100%** (zero deletions, `Primary-Laptop` still `ACTIVE`).

### Step 4 — Deploy Supabase Edge Functions (`rvsehwtcjzdokivkwzti` — Dark Mode)
1. First verify production Edge Function secrets in Supabase Dashboard (`rvsehwtcjzdokivkwzti` -> **Edge Functions -> Secrets**):
   - Set/confirm `BILLING_ENVIRONMENT=production`
   - Confirm `RAZORPAY_TEST_MODE_ENABLED` is `false` or unset
   - Confirm `RAZORPAY_LIVE_MODE_ENABLED` is `false` or unset
   - Confirm `BILLING_EMERGENCY_KILL_SWITCH` is `false` or unset
   - Confirm **ZERO** `rzp_test_*` keys and **ZERO** `rzp_live_*` keys are configured during dark launch.
2. Deploy **Wave 1 (Core Fleet)** first and verify `Primary-Laptop` telemetry ingestion continues cleanly:
   ```powershell
   npx supabase functions deploy ingest-telemetry --project-ref rvsehwtcjzdokivkwzti --no-verify-jwt
   npx supabase functions deploy pair-device --project-ref rvsehwtcjzdokivkwzti --no-verify-jwt
   npx supabase functions deploy device-manage --project-ref rvsehwtcjzdokivkwzti --no-verify-jwt
   ```
   *(All functions validate user JWTs directly via Supabase Auth in `_shared/supabase.ts` — supporting both legacy HS256 and ECC P-256 — or per-device SHA-256 keys / single-use pairing codes as configured in `supabase/config.toml`.)*
3. Deploy **Wave 2 (Dark-Launched Billing — Fail-Closed `503 LIVE_PAYMENTS_DISABLED`)**:
   ```powershell
   npx supabase functions deploy billing-checkout --project-ref rvsehwtcjzdokivkwzti --no-verify-jwt
   npx supabase functions deploy billing-lifecycle --project-ref rvsehwtcjzdokivkwzti --no-verify-jwt
   npx supabase functions deploy razorpay-webhook --project-ref rvsehwtcjzdokivkwzti --no-verify-jwt
   ```

### Step 5 — Render Web Application Deployment (`digital-black-box-cloud`)
1. Merge the verified `phase6d-production-launch` branch into `saas-v1` (fast-forward or clean merge commit) and push `saas-v1` after final approval.
2. In **Render Dashboard (`digital-black-box-cloud`) -> Environment**, verify all variables match `render.yaml` dark-launch defaults:
   - `APP_MODE=cloud_public`
   - `PUBLIC_SIGNUP_ENABLED=false`
   - `BILLING_ENFORCEMENT_MODE=beta_grandfather`
   - `BILLING_ENVIRONMENT=production`
   - `RAZORPAY_TEST_MODE_ENABLED=false`
   - `RAZORPAY_LIVE_MODE_ENABLED=false`
   - `BILLING_EMERGENCY_KILL_SWITCH=false`
   - `FORCE_HTTPS=1`, `TRUST_PROXY_COUNT=1`, `APP_RATE_LIMIT_ENABLED=1`, `FLASK_DEBUG=0`, `BLACKBOX_CLOUD_SYNC_ENABLED=0`
   - Existing `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, `APP_BASE_URL`, `FLASK_SECRET_KEY` unchanged.
3. Click **Manual Deploy -> Deploy latest commit** (`autoDeploy` remains `false`).

### Step 6 — Production Read-Only Dark-Launch Smoke Tests
Run these read-only checks once Render reports **Live**:
```powershell
$base = "https://digital-black-box-cloud.onrender.com"

# 1. Health endpoint
Invoke-RestMethod "$base/healthz"
# Expected: status = ok, mode = cloud_public

# 2. Public pages & legal drafts return 200 with strict CSP (no checkout.razorpay.com)
foreach ($p in @("/", "/pricing", "/privacy", "/terms", "/refund-policy", "/auth/register")) {
    $r = Invoke-WebRequest -Uri "$base$p" -UseBasicParsing
    $hasRzp = $r.Content -match "checkout\.razorpay\.com"
    Write-Output "$p -> HTTP $($r.StatusCode), razorpay_script=$hasRzp, csp=$($r.Headers['Content-Security-Policy'])"
}
# Expected: HTTP 200 on all, razorpay_script=False on all, Closed Beta notice on /auth/register

# 3. Direct POST to /auth/register rejected (403/400)
try {
    Invoke-WebRequest -Method Post -Uri "$base/auth/register" -UseBasicParsing -ErrorAction Stop
    Write-Output "UNEXPECTED 200 on POST /auth/register!"
} catch {
    Write-Output "POST /auth/register blocked as expected: HTTP $([int]$_.Exception.Response.StatusCode)"
}

# 4. Dark-launched billing Edge Function fails closed (503 LIVE_PAYMENTS_DISABLED or 401)
try {
    Invoke-WebRequest -Method Post -Uri "https://rvsehwtcjzdokivkwzti.supabase.co/functions/v1/billing-checkout" -ContentType "application/json" -Body '{"action":"create_subscription","plan_code":"PRO"}' -UseBasicParsing -ErrorAction Stop
    Write-Output "UNEXPECTED 200 on billing-checkout!"
} catch {
    Write-Output "billing-checkout fail-closed as expected: HTTP $([int]$_.Exception.Response.StatusCode)"
}
```
Then sign in with your existing production Beta account in the browser:
- Verify `/cloud`, `/cloud/devices` (`Primary-Laptop` syncing cleanly; `last_seen_at` advancing with Windows Agent `v2.1.1`), `/cloud/monitoring`, and `/cloud/incidents` (Cloud Time Machine + PDF/JSON report download).
- Verify `/cloud/billing` displays `PRO / BETA_GRANDFATHERED`, live payments disabled, zero `checkout.razorpay.com` script loads, and read-only plan previews intact.

### Step 7 — Non-Destructive Rollback & Recovery Plan
1. **Render Instant Rollback**: In Render Dashboard -> **Events**, roll back to the previous Phase 6A deploy (`PUBLIC_SIGNUP_ENABLED=false`).
2. **Edge Functions Rollback**: Check out Phase 6A commit `4457c4c` for `supabase/functions/` and re-deploy `ingest-telemetry`, `pair-device`, and `device-manage` to `rvsehwtcjzdokivkwzti`; keep `billing-checkout`, `billing-lifecycle`, and `razorpay-webhook` dark (`RAZORPAY_LIVE_MODE_ENABLED=false`) or remove them.
3. **Database Recovery**:
   - **Normal Web/Edge Rollback**: Requires **zero destructive SQL changes** because migrations `202612120001`–`0015` are additive and keep `allow_test_mode_activation=FALSE` and `allow_live_mode_activation=FALSE`.
   - **Full Disaster Recovery (only if schema corruption or unrecoverable fault occurs)**: Schedule a brief maintenance window, pause `Primary-Laptop` sync, and restore the verified Step 1 `prod_schema_<stamp>.sql` + `prod_data_<stamp>.sql` dumps.

---

## 5. Remaining Blockers (Separated by Gate)

### A. Blockers Before Production **Dark Launch** (Payments OFF, Signup OFF)
1. **Operator Approval** to merge `phase6d-production-launch` into `saas-v1` and execute Steps 1–6 above.
2. **Verified Production Backup & Local Restore** (Step 1) + **Read-Only Parity Check** (Step 2) on `rvsehwtcjzdokivkwzti`.

### B. Blockers Before Enabling **Live Payments & Public Signup** (Separate Later Gate — NOT Part of Dark Launch)
1. **Operator Legal Details & Counsel Review (12 Required Items)**:
   - Legal entity / proprietor name, registered business address & country
   - Privacy/support/legal email, security/abuse email, billing/refund email
   - Grievance officer name & email (India E-Commerce Rules / Razorpay KYC)
   - Governing law & jurisdiction/venue
   - Approved refund eligibility window & confirmation of `5–7 business days` settlement wording
   - Effective date
   - Counsel-approved Terms §10 warranty disclaimer, liability cap & indemnification clauses
   - GSTIN or unregistered below-threshold confirmation matching Razorpay Live KYC
   - Removal of `DRAFT` banners from `public_privacy.html`, `public_terms.html`, and `public_refund_policy.html`
2. **Razorpay Live Account Onboarding**: Live KYC approval, Live Monthly Plans (`PRO` ₹299, `BUSINESS` ₹999), Live Webhook endpoint with all 20 events subscribed, and `rzp_live_*` secrets stored strictly in production Supabase Edge Function secrets.
3. **Public Signup Abuse Controls & Capacity Upgrade Readiness**: Confirm Supabase Auth signup rate limits / CAPTCHA (Turnstile or hCaptcha) before setting `PUBLIC_SIGNUP_ENABLED=true`, plus hosting/DB capacity monitoring plan (Render & Supabase Free Tier limits documented in `docs/PHASE6A_SUBSCRIPTIONS_AND_CAPACITY.md`).
4. **Hosted Dispute Verification Limitation**: Accepted operational monitoring plan for first live dispute (Section 2).
