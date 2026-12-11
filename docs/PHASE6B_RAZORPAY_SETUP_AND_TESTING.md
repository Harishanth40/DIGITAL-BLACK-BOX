# Digital Black Box — Phase 6B Razorpay Test-Mode Setup & Staging Verification Guide

> **Scope & Safety Gate**: Phase 6B supports **Razorpay Test Mode ONLY** (`rzp_test_*`). All live keys (`rzp_live_*`), real payments, and public user signups (`PUBLIC_SIGNUP_ENABLED=false`) remain strictly disabled. Restrict all live integration testing to staging Supabase project **`dxmzehfxadzetlhwidoc`**. Do **not** touch production Supabase (`rvsehwtcjzdokivkwzti`), Render, or existing `.env` / `data/device_credentials.json`.

---

## 1. Hardened Security Architecture Overview

1. **Multi-Layer Production Block (Test Payments Can NEVER Activate Production)**:
   - **Database Layer**: `public.billing_runtime_config` defaults to `('production', allow_test_mode_activation = FALSE)` with `SELECT`-only grant for `service_role` (zero write grants for `anon`, `authenticated`, or `service_role`). All five Phase 6B RPCs raise `42501 TEST_PAYMENTS_BLOCKED_IN_PRODUCTION` unless a staging DBA explicitly enables `('staging', TRUE)`.
   - **Edge Function Layer**: Both `billing-checkout` and `razorpay-webhook` require BOTH `BILLING_ENVIRONMENT` in `("staging", "development")` AND `RAZORPAY_TEST_MODE_ENABLED=true`. Missing `BILLING_ENVIRONMENT` defaults to `"production"` and returns `403 TEST_PAYMENTS_BLOCKED_IN_PRODUCTION`.
   - **Flask / Render Layer**: `CloudConfig` defaults `billing_environment` to `"production"` in `APP_MODE=cloud_public` (`render.yaml` & `Dockerfile` also explicitly set `BILLING_ENVIRONMENT=production` and `RAZORPAY_TEST_MODE_ENABLED=false`) and forcibly overrides `razorpay_test_mode_enabled = False` whenever `billing_environment == "production"`.
   - **Key & Constraint Layer**: Both Deno and Python reject `rzp_live_*` (`403 LIVE_PAYMENTS_FORBIDDEN`), and `payment_transactions` enforces `CHECK (is_test_mode = TRUE)`.
2. **Strict Verified-Capture Activation ONLY**:
   - Paid entitlements activate **ONLY** after verifying ALL of:
     - Official Razorpay subscription signature bound to the **server-stored `subscription_id`**:
       `HMAC_SHA256(razorpay_payment_id + "|" + stored_subscription_id, RAZORPAY_KEY_SECRET)`
     - Live Razorpay `GET /v1/payments/{id}` -> `status === "captured"` (NEVER `authorized`!), `currency === "INR"`, `amount === exact plan price` (`29900` PRO / `99900` BUSINESS — NEVER `>=`!).
     - Live Razorpay `GET /v1/invoices/{invoice_id}` -> `status === "paid"`, `subscription_id === stored_subscription_id`, exact INR amount, matching `payment_id`.
     - Live Razorpay `GET /v1/subscriptions/{id}` -> `status === "active"` (NEVER `authenticated`!), `plan_id === expected_razorpay_plan_id`, and non-empty `notes.owner_id === authenticated_user_id`.
   - **`subscription.activated`, `subscription.authenticated` (mandate auth), and browser success alone NEVER activate paid access.**
3. **Anti-Race, Anti-Replay & Out-of-Order Webhook Safety**:
   - `reserve_razorpay_checkout_slot` acquires a per-owner advisory lock and unique partial index (`WHERE status IN ('PENDING', 'CREATED')`) BEFORE calling Razorpay API — preventing concurrent duplicate subscriptions and reusing fresh `<15m` checkouts idempotently.
   - Unique partial indexes on `provider_payment_id` and `provider_invoice_id (WHERE status = 'CAPTURED')` block cross-account/cross-subscription replay while still allowing failed-invoice retries to succeed.
   - Webhooks verify `X-Razorpay-Signature` over raw UTF-8 bytes, deduplicate via `billing_webhook_events(provider_event_id UNIQUE)` (allowing retry if prior status was `FAILED`), return HTTP `503` on transient Razorpay API outages for automatic retry recovery, and protect active subscriptions from older delayed failure/cancel events using `user_subscriptions.last_billing_event_at`.
4. **Complimentary Beta & Zero-Data-Loss Protection**:
   - Existing `BETA_GRANDFATHERED` users keep complimentary `PRO` access (`₹0`), cannot accidentally pay for `PRO` (`409`), and automatically revert to `PRO / BETA_GRANDFATHERED` if a Business test upgrade fails or cancels. No customer devices, credentials, telemetry, or incidents are ever deleted.

---

## 2. Razorpay Test-Mode Account Setup (Free Developer Sandbox)

1. Sign up or log in at [https://dashboard.razorpay.com](https://dashboard.razorpay.com).
2. Confirm the top environment toggle is set to **Test Mode** (orange banner — **never** switch to Live Mode for Phase 6B).
3. **Generate Test API Keys**:
   - Go to **Account & Settings -> API Keys -> Generate Test Key**.
   - Save the **Key ID** (`rzp_test_...`) and **Key Secret** securely (never commit to Git or paste into frontend JS / Windows agent).
4. **Create Monthly INR Test Subscription Plans**:
   - Go to **Subscriptions -> Plans -> + New Plan** (in **Test Mode**):
     - **PRO Plan**: Name `Digital Black Box Pro (Test)`, Billing Frequency `Every 1 Month`, Amount `₹299` (`29900` paise), Currency `INR`. Copy `plan_...` -> `RAZORPAY_PLAN_ID_PRO`.
     - **BUSINESS Plan**: Name `Digital Black Box Business (Test)`, Billing Frequency `Every 1 Month`, Amount `₹999` (`99900` paise), Currency `INR`. Copy `plan_...` -> `RAZORPAY_PLAN_ID_BUSINESS`.
   - *(FREE ₹0 requires no Razorpay plan.)*
5. **Create a Strong Webhook Secret & Staging Webhook Endpoint**:
   - Generate a random 64-character hex secret locally in PowerShell:
     ```powershell
     & ".\.venv\Scripts\python.exe" -c "import secrets; print(secrets.token_hex(32))"
     ```
   - In Razorpay Test Mode -> **Account & Settings -> Webhooks -> + Add New Webhook**:
     - **Webhook URL**: `https://dxmzehfxadzetlhwidoc.supabase.co/functions/v1/razorpay-webhook`
     - **Secret**: paste your generated random webhook secret.
     - **Active Events** (check all 7):
       - `subscription.authenticated`
       - `subscription.activated`
       - `subscription.charged`
       - `payment.captured`
       - `payment.failed`
       - `subscription.halted`
       - `subscription.cancelled`

---

## 3. Staging Deployment Steps (`dxmzehfxadzetlhwidoc` ONLY)

> **Prerequisite**: Staging Phase 2 and Phase 6A migrations must already be applied on `dxmzehfxadzetlhwidoc`.

### Step 1 — Create Separate Disposable Payment Test Account (Keep Accounts A & B Clean!)
In Staging Supabase Dashboard (`https://dxmzehfxadzetlhwidoc.supabase.co`) -> **Authentication -> Users -> Add user -> Create new user**:
- Email: `paytest-staging-c@example.com`
- Password: `<strong-disposable-staging-password>`
- Check **Auto Confirm User** = ON
- *(Keep `beta-staging-a@example.com` as untouched `BETA_GRANDFATHERED` PRO and `free-staging-b@example.com` as untouched `FREE` baseline for isolation verification!)*

### Step 2 — Apply Phase 6B SQL Migrations on Staging
- **Fresh staging setup**:
  1. Open Staging Supabase Dashboard (`https://dxmzehfxadzetlhwidoc.supabase.co`) -> **SQL Editor**.
  2. Paste and run local gitignored `staging_phase6b_setup.sql` (single `BEGIN; ... COMMIT;` wrapping `202612120001_phase6b_razorpay_payments_schema.sql` + `202612120002_phase6b_razorpay_rls_and_grants.sql` + `202612120003_phase6b_payment_failure_idempotency.sql` + the staging-only `UPDATE public.billing_runtime_config SET environment_name = 'staging', allow_test_mode_activation = TRUE WHERE id = TRUE;`).
- **Incremental upgrade on staging where `0001` + `0002` are already applied (preserves all accounts, active PRO subscriptions, and payment history)**:
  1. Open Staging Supabase Dashboard (`https://dxmzehfxadzetlhwidoc.supabase.co`) -> **SQL Editor**.
  2. Paste and run local gitignored `staging_phase6b_migration_0003.sql` (single `BEGIN; ... COMMIT; NOTIFY pgrst, 'reload schema';` wrapping **only** `202612120003_phase6b_payment_failure_idempotency.sql`).
  3. Confirm the query completes cleanly with zero errors — it replaces only `public.record_razorpay_payment_failure` and `public.process_razorpay_webhook_event` in-place and leaves all tables, RLS policies, grants, `billing_runtime_config`, active subscriptions, and payment records untouched.
- **Read-only verification**:
  Run read-only `staging_phase6b_verify.sql` and confirm:
   - `billing_runtime_config` shows `environment_name = 'staging'`, `allow_test_mode_activation = true`.
   - `billing_runtime_config`, `payment_transactions`, and `billing_webhook_events` all show `rls_enabled = true` and `rls_forced = true`.
   - `anon` has **0** privileges on all tables and functions.
   - `authenticated` has column-scoped `SELECT` ONLY on `payment_transactions` and **0** privileges on `billing_runtime_config`, `billing_webhook_events`, or any Phase 6B RPC.
   - `service_role` has `SELECT`-only on `billing_runtime_config`, `SELECT/INSERT/UPDATE` (zero `DELETE`) on `payment_transactions` & `billing_webhook_events`, and `EXECUTE` on all 5 Phase 6B RPCs (each showing `config = {search_path=}`).
   - `beta-staging-a@example.com` remains untouched as `PRO / BETA_GRANDFATHERED` and `paytest-staging-c@example.com` preserves its existing subscription state.

### Step 3 — Set Staging Edge Function Secrets (Never Production!)
> **Important on `RAZORPAY_KEY_ID`**: Paste the raw Razorpay Test Mode **Key ID** starting with `rzp_test_` (e.g., `rzp_test_1DP5mmOlF5G5ag`, **not** the Key Secret and **not** a placeholder) with no literal quotes.
> **Important on Supabase API Keys**: Staging uses the modern opaque `sb_publishable_*` and `sb_secret_*` keys (`phase6b_staging` automatically injected inside `SUPABASE_SECRET_KEYS`) with legacy API keys disabled and ECC P-256 (`ES256`) JWT signing active. All five Edge Functions resolve `phase6b_staging` from `SUPABASE_SECRET_KEYS` automatically and send opaque keys via `apikey` only.

```powershell
npx supabase secrets set --project-ref dxmzehfxadzetlhwidoc `
  BILLING_ENVIRONMENT=staging `
  RAZORPAY_TEST_MODE_ENABLED=true `
  RAZORPAY_KEY_ID=rzp_test_REPLACE_WITH_ACTUAL_TEST_KEY_ID `
  RAZORPAY_KEY_SECRET=REPLACE_WITH_ACTUAL_TEST_KEY_SECRET `
  RAZORPAY_WEBHOOK_SECRET=REPLACE_WITH_ACTUAL_WEBHOOK_SECRET `
  RAZORPAY_PLAN_ID_PRO=plan_REPLACE_PRO `
  RAZORPAY_PLAN_ID_BUSINESS=plan_REPLACE_BUSINESS
```

### Step 4 — Redeploy Edge Functions to Staging ONLY
All five Edge Functions share `_shared/supabase.ts` (resolving `SUPABASE_SECRET_KEYS["phase6b_staging"]` with production fallback) and verify user JWTs (ECC P-256 `ES256` & legacy `HS256`) inside the function via Supabase Auth (`--no-verify-jwt` matches `supabase/config.toml` so revoked legacy HS256 gateway checks do not block valid ECC P-256 sessions).

- **Incremental update for Migration 0003** (only `razorpay-webhook` changed to add `payment.failed` invoice->subscription lookup):
  ```powershell
  npx supabase functions deploy razorpay-webhook --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
  ```
- **Full staging deploy (all five Edge Functions)**:
  ```powershell
  npx supabase functions deploy ingest-telemetry --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
  npx supabase functions deploy pair-device --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
  npx supabase functions deploy device-manage --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
  npx supabase functions deploy billing-checkout --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
  npx supabase functions deploy razorpay-webhook --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
  ```
Confirm in Staging Dashboard -> **Edge Functions**:
- All 5 functions deployed from `phase6b-payments` with `Verify JWT = OFF` (strict in-function verification active on `device-manage` & `billing-checkout`; device SHA-256 key on `ingest-telemetry`; single-use code on `pair-device`; raw-byte HMAC-SHA256 on `razorpay-webhook`).

---

## 4. Testing End-to-End Against Staging (`dxmzehfxadzetlhwidoc`)

### A. Offline Automated Regression Suite (No External Calls)
```powershell
& ".\.venv\Scripts\python.exe" -W default -m unittest discover -s tests -v
```

### B. Real Staging Database & Edge Function Security Suite
```powershell
$env:RUN_LIVE_PHASE6B_STAGING_TESTS = "1"
$env:STAGING_SUPABASE_URL = "https://dxmzehfxadzetlhwidoc.supabase.co"
$env:STAGING_SUPABASE_PUBLISHABLE_KEY = "<staging-sb_publishable-key>"
$env:STAGING_BETA_EMAIL = "beta-staging-a@example.com"
$env:STAGING_BETA_PASSWORD = "<beta-password>"
$env:STAGING_FREE_EMAIL = "free-staging-b@example.com"
$env:STAGING_FREE_PASSWORD = "<free-password>"
# Dedicated disposable payment test account (recommended — keeps Account A & B completely clean):
$env:STAGING_PAYTEST_EMAIL = "paytest-staging-c@example.com"
$env:STAGING_PAYTEST_PASSWORD = "<paytest-password>"
# Optional — enables signed webhook tests & opaque sb_secret_ (phase6b_staging) verification:
$env:STAGING_RAZORPAY_WEBHOOK_SECRET = "<staging-webhook-secret>"
$env:STAGING_SUPABASE_SECRET_KEY = "<staging-sb_secret-phase6b_staging-key>"
# Optional — explicitly confirms a revoked legacy key is rejected (401/403):
# $env:STAGING_REVOKED_LEGACY_KEY = "<revoked-legacy-key>"

& ".\.venv\Scripts\python.exe" -W default -m unittest tests.test_phase6b_live_staging_optional -v
```
Clean up PowerShell session variables immediately afterward:
```powershell
Remove-Item Env:RUN_LIVE_PHASE6B_STAGING_TESTS, Env:STAGING_SUPABASE_URL, Env:STAGING_SUPABASE_PUBLISHABLE_KEY, Env:STAGING_BETA_EMAIL, Env:STAGING_BETA_PASSWORD, Env:STAGING_FREE_EMAIL, Env:STAGING_FREE_PASSWORD, Env:STAGING_PAYTEST_EMAIL, Env:STAGING_PAYTEST_PASSWORD, Env:STAGING_RAZORPAY_WEBHOOK_SECRET, Env:STAGING_SUPABASE_SECRET_KEY, Env:STAGING_REVOKED_LEGACY_KEY -ErrorAction SilentlyContinue
```

### C. Manual Browser Checkout Verification (Local Flask -> Staging Supabase)
Run a temporary local Flask server pointed strictly at staging (without editing `.env`):
```powershell
$env:APP_MODE = "cloud_public"
$env:PUBLIC_SIGNUP_ENABLED = "false"
$env:BILLING_ENFORCEMENT_MODE = "enforce"
$env:BILLING_ENVIRONMENT = "staging"
$env:RAZORPAY_TEST_MODE_ENABLED = "true"
$env:SUPABASE_URL = "https://dxmzehfxadzetlhwidoc.supabase.co"
$env:SUPABASE_PUBLISHABLE_KEY = "<staging-publishable-key>"
$env:FLASK_SECRET_KEY = (& ".\.venv\Scripts\python.exe" -c "import secrets; print(secrets.token_hex(32))")
& ".\.venv\Scripts\python.exe" -m waitress --host=127.0.0.1 --port=5055 wsgi:application
```
Open `http://127.0.0.1:5055/cloud/billing`, sign in with **`paytest-staging-c@example.com`**, and test:
1. **Failure flow** (e.g. Razorpay Test UPI `failure@razorpay`): confirms `FAILED` row in Payment History, forensic error banner, and account stays `FREE`.
2. **Success flow** (e.g. Razorpay Test UPI `success@razorpay` or official test card): confirms `CAPTURED` (`HMAC + API`) row with Payment ID + Invoice ID + Subscription ID, activates `PRO`/`BUSINESS`, records audit log, and refreshes KPIs without reload.
3. **Beta account check**: sign in with `beta-staging-a@example.com` and confirm complimentary `PRO` button is disabled (`PRO INCLUDED (COMPLIMENTARY BETA)`) and never charged.

### D. Post-Test Cleanup (Cancel Disposable Razorpay Test Subscriptions + Reset Disposable Account)

Always cancel disposable Razorpay Test Mode subscriptions **before** clearing staging transaction history so no test subscription continues generating renewal webhooks:

1. **List all disposable staging `sub_*` IDs** (read-only query in Staging SQL Editor):
   ```sql
   SELECT DISTINCT pt.provider_subscription_id, pt.plan_code, pt.status, pt.created_at
   FROM public.payment_transactions AS pt
   JOIN auth.users AS u ON u.id = pt.owner_id
   WHERE pg_catalog.lower(u.email) = 'paytest-staging-c@example.com'
     AND pt.provider_subscription_id IS NOT NULL
   ORDER BY pt.created_at DESC;
   ```
2. **Cancel every disposable Razorpay Test Mode subscription** using **either**:
   - **Option 1 (Razorpay Dashboard — Test Mode)**: Switch top toggle to **Test Mode** -> **Subscriptions** -> open each disposable `sub_*` created for `paytest-staging-c@example.com` -> **Cancel Subscription** -> **Cancel Immediately**.
   - **Option 2 (Test-Mode-Guarded PowerShell Script — refuses any `rzp_live_*` key)**:
     ```powershell
     $rzpKeyId = "rzp_test_REPLACE_WITH_STAGING_TEST_KEY_ID"
     $rzpKeySecret = "REPLACE_WITH_STAGING_TEST_KEY_SECRET"
     $subIds = @("sub_REPLACE_1", "sub_REPLACE_2")

     if (-not $rzpKeyId.StartsWith("rzp_test_")) { throw "ABORTED: rzp_test_ key required!" }
     $basic = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${rzpKeyId}:${rzpKeySecret}"))
     $headers = @{ Authorization = "Basic $basic"; "Content-Type" = "application/json" }

     foreach ($sid in $subIds) {
         try {
             $res = Invoke-RestMethod -Method Post `
                 -Uri "https://api.razorpay.com/v1/subscriptions/$sid/cancel" `
                 -Headers $headers -Body '{"cancel_at_cycle_end":0}'
             Write-Host "Canceled $sid -> status=$($res.status)"
         } catch {
             Write-Warning "Skipped/already ended ${sid}: $($_.Exception.Message)"
         }
     }
     Clear-Variable rzpKeyId, rzpKeySecret, basic, headers -ErrorAction SilentlyContinue
     ```
3. **Reset the disposable staging database account**:
   Paste and run gitignored `staging_phase6b_cleanup.sql` in Staging SQL Editor (`dxmzehfxadzetlhwidoc` ONLY):
   - Refuses to run unless `billing_runtime_config.environment_name = 'staging'`.
   - Refuses to modify any `BETA_GRANDFATHERED` account.
   - Resets **only** `paytest-staging-c@example.com` back to clean `FREE / ACTIVE` and cleans its test `payment_transactions` & `billing_webhook_events`.
   - Never modifies `beta-staging-a@example.com`, `free-staging-b@example.com`, or any device/telemetry/incident rows.
4. **Confirm clean post-cleanup state**:
   Run read-only `staging_phase6b_verify.sql` Query #8 and verify `paytest-staging-c@example.com` is `FREE / ACTIVE` and `beta-staging-a@example.com` remains `PRO / BETA_GRANDFATHERED`.

---

## 5. Non-Destructive Rollback (Staging Only)

```sql
BEGIN;
DROP FUNCTION IF EXISTS public.process_razorpay_webhook_event(TEXT, TEXT, TEXT, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB);
DROP FUNCTION IF EXISTS public.record_razorpay_payment_failure(UUID, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB);
DROP FUNCTION IF EXISTS public.verify_and_activate_razorpay_payment(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, BOOLEAN, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB);
DROP FUNCTION IF EXISTS public.finalize_razorpay_checkout_slot(UUID, UUID, TEXT, BOOLEAN, TEXT, TEXT, JSONB);
DROP FUNCTION IF EXISTS public.reserve_razorpay_checkout_slot(UUID, TEXT, TEXT);
DROP TABLE IF EXISTS public.billing_webhook_events;
DROP TABLE IF EXISTS public.payment_transactions;
DROP TABLE IF EXISTS public.billing_runtime_config;
ALTER TABLE public.user_subscriptions DROP COLUMN IF EXISTS last_billing_event_at;
ALTER TABLE public.user_subscriptions DROP COLUMN IF EXISTS is_test_subscription;
ALTER TABLE public.subscription_plans DROP COLUMN IF EXISTS razorpay_test_plan_id;
COMMIT;
NOTIFY pgrst, 'reload schema';
```
*(Preserves 100% of Phase 2–6A users, devices, credentials, telemetry, incidents, and subscriptions.)*

---

## 6. Future Enhancements (Deferred Beyond Phase 6B)

### Separate Month / Year Card Expiry Dropdown UI
- **Desired UX**: Replace manual `MM/YY` typing with separate accessible, responsive `<select>` dropdowns for **Month (`01`–`12`)** and **Year (current year through +15 years)** with expired month/year combinations dynamically disabled.
- **Why Deferred in Phase 6B**:
  - Digital Black Box intentionally retains **Razorpay Standard Checkout** (`https://checkout.razorpay.com/v1/checkout.js`) to keep PCI DSS scope at **SAQ A** (no cardholder data inputs in our page DOM or backend), preserve native RBI-compliant recurring card tokenization/e-Mandate & UPI AutoPay support, and stay within zero-budget operations.
  - Razorpay Standard Checkout renders card inputs inside a cross-origin hosted iframe and does not expose field-level DOM customization; script injection into the iframe is forbidden.
- **Prerequisites for Future Implementation**:
  1. Official payment-gateway support for custom card-expiry dropdowns on recurring subscriptions (either Razorpay account-team approval for Custom Checkout + RBI recurring tokenization, or a gateway/orchestrator providing PCI SAQ A hosted field components).
  2. Formal **PCI DSS SAQ A-EP** compliance readiness (including quarterly ASV scans, WAF/hardening, and PCI DSS v4.0.1 Requirements 6.4.3 / 11.6.1 script authorization & integrity monitoring) if card inputs are rendered in merchant-controlled DOM, while keeping raw PAN/CVV/expiry completely off Digital Black Box servers.
  3. Full regression verification preserving server-side HMAC signature validation, captured-payment + paid-invoice verification, webhook deduplication, and `BETA_GRANDFATHERED` protection.
