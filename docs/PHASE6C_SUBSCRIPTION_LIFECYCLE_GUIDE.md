# Digital Black Box — Phase 6C Subscription Lifecycle Management Guide

> **Scope & Safety Gate**: Phase 6C builds complete Razorpay Test-Mode subscription lifecycle automation (automatic renewals, end-of-period cancellation, failed-renewal retry handling, non-destructive automatic downgrade, zero-double-charge `PRO -> BUSINESS` upgrades, missed-webhook reconciliation, and in-app billing notifications) strictly on staging project **`dxmzehfxadzetlhwidoc`**. Production payments (`rvsehwtcjzdokivkwzti`, Render) and public signup (`PUBLIC_SIGNUP_ENABLED=false`) remain disabled.

---

## 1. Key Lifecycle Guarantees

1. **Automatic Renewal (`subscription.charged` / `payment.captured` / `invoice.paid`)**:
   - Independently verified via live Razorpay REST API (`captured` payment + `paid` invoice + exact INR amount + matching `plan_id` + `notes.owner_id`, supporting final-cycle `completed` subscriptions).
   - Advances `current_period_start`, `current_period_end`, `next_billing_at`, and `renewal_count`; logs a single idempotent `SUBSCRIPTION_RENEWED` audit entry and deduplicated `RENEWAL_SUCCEEDED` notification.
2. **End-of-Period Cancellation (`POST /api/cloud/billing/subscription/cancel`)**:
   - Requires explicit user confirmation (`confirm_cancel: true`) in the dark forensic confirmation dialog.
   - Calls `POST /v1/subscriptions/{id}/cancel` (`cancel_at_cycle_end: 1` for `ACTIVE`, `0` for `PAST_DUE`/`PENDING`/`HALTED` to stop retries immediately) and preserves paid features until `current_period_end`.
3. **Failed Renewal (`subscription.pending` -> `subscription.halted`)**:
   - Preserves already-paid access strictly through `current_period_end` in both PostgreSQL RLS (`get_effective_entitlements`) and Flask (`resolve_user_entitlements`).
   - Blocks creating duplicate overlapping subscriptions while Razorpay retries (`409 RENEWAL_RETRY_IN_PROGRESS`) and surfaces a validated Razorpay hosted retry link (`https://rzp.io/...` / `https://api.razorpay.com/...` / `https://pages.razorpay.com/...`).
4. **Automatic Non-Destructive Downgrade**:
   - Expired subscriptions automatically transition to `FREE / EXPIRED` (`billing_provider = 'NONE'`) with **zero deletion** of devices, credentials, telemetry, or incidents.
   - Existing `BETA_GRANDFATHERED` users always revert to complimentary `PRO / BETA_GRANDFATHERED` (`billing_provider = 'BETA_COMPLIMENTARY'`), never `FREE`.
   - Upgrading after expiry immediately restores visibility of preserved history, Cloud Time Machine snapshots, and device enrollment slots.
5. **Zero-Double-Charge `PRO -> BUSINESS` Upgrade (Cards + UPI AutoPay Compatible)**:
   - Uses a universal replace-on-verified-capture strategy (avoiding Razorpay's unsupported UPI `PATCH /subscriptions/:id` plan change).
   - Cancels the superseded `PRO` Razorpay subscription (`cancel_at_cycle_end: 0`) strictly **after** `BUSINESS` capture is verified, with crash-safe retry via `reconcile_subscription` if Razorpay returns 5xx.
   - Failed `BUSINESS` upgrade attempts leave existing `PRO` untouched.

---

## 2. Staging Deployment Steps (`dxmzehfxadzetlhwidoc` ONLY)

### Step 0 — Pre-Migration Staging Backup (Supabase Free Plan Compatible)
Before applying any schema migration on staging (`dxmzehfxadzetlhwidoc`), capture a logical snapshot of billing & subscription tables:
1. **Option A — SQL Editor JSON Snapshot (zero CLI credentials required):**
   Run the following read-only query in Staging Supabase SQL Editor and download/save the JSON result outside the Git repository:
   ```sql
   SELECT jsonb_build_object(
       'captured_at_utc', pg_catalog.now(),
       'billing_runtime_config', (SELECT COALESCE(jsonb_agg(t), '[]'::jsonb) FROM public.billing_runtime_config AS t),
       'subscription_plans', (SELECT COALESCE(jsonb_agg(t), '[]'::jsonb) FROM public.subscription_plans AS t),
       'user_subscriptions', (SELECT COALESCE(jsonb_agg(t), '[]'::jsonb) FROM public.user_subscriptions AS t),
       'subscription_entitlement_overrides', (SELECT COALESCE(jsonb_agg(t), '[]'::jsonb) FROM public.subscription_entitlement_overrides AS t),
       'payment_transactions', (SELECT COALESCE(jsonb_agg(t), '[]'::jsonb) FROM public.payment_transactions AS t),
       'billing_webhook_events', (SELECT COALESCE(jsonb_agg(t), '[]'::jsonb) FROM public.billing_webhook_events AS t),
       'subscription_audit_logs', (SELECT COALESCE(jsonb_agg(t), '[]'::jsonb) FROM public.subscription_audit_logs AS t)
   ) AS phase6b_pre_migration_snapshot;
   ```
2. **Option B — Full Schema + Data Logical Dump (`pg_dump`, if installed locally):**
   Export to a local folder **outside** this workspace (never inside the Git repo) using the staging direct connection string.

### Step 1 — Apply Incremental Migrations `202612120004` + `202612120005` on Staging
1. Open Staging Supabase Dashboard (`https://dxmzehfxadzetlhwidoc.supabase.co`) -> **SQL Editor**.
2. Paste and run local gitignored `staging_phase6c_migration_0004_0005.sql` (`BEGIN; ... COMMIT; NOTIFY pgrst, 'reload schema';`).
   - Previously applied migrations (`202612100001` through `202612120003`) are untouched.
3. Run read-only `staging_phase6c_verify.sql` and confirm:
   - `billing_notifications` has `rls_enabled = true` and `rls_forced = true`.
   - `anon` has **0** privileges on all billing tables and RPCs.
   - `authenticated` has `UPDATE` ONLY on `billing_notifications.read_at` (zero `INSERT`/`DELETE` and zero write grants on `user_subscriptions` or `payment_transactions`), and NEVER has `SELECT` on `external_customer_id`, `external_subscription_id`, or `superseded_subscription_id`.
   - All 14 Phase 6C/6B RPCs show `proconfig = {search_path=}`, `anon_exec = false`, `auth_exec = false`, `srv_exec = true`.

### Step 1B — Apply Incremental Migration `202612120006` (Failure Notification Idempotency)
1. Paste and run local gitignored `staging_phase6c_migration_0006.sql` (wraps `supabase/migrations/202612120006_phase6c_failure_notification_idempotency.sql` with a strict `IS DISTINCT FROM 'staging'` guard in one atomic transaction).
   - Replaces **only** `public.record_razorpay_payment_failure` and `public.process_razorpay_webhook_event` in-place (identical signatures, empty `search_path`, `service_role`-only EXECUTE grants).
   - Keys failed upgrade notifications by `'upgrade_fail:tx:' || <canonical_tx_id>` and failed renewal retries by `'retry:tx:' || <canonical_tx_id>` so concurrent browser + webhook callbacks produce strictly **one** notification per distinct failed attempt.
2. Run rollback-only local gitignored `staging_phase6c_expiry_simulation.sql` in the Staging SQL Editor to verify all **14** computed assertions (Suites 1–4: 2-device no-login expiry quota enforcement & zero data deletion, automatic renewal + duplicate/out-of-order replay protection, concurrent failure notification deduplication, and post-rollback live state parity) with zero persistent mutations.

### Step 1C — Apply Incremental Migration `202612120007` (Abandoned Checkout Closure on Cancellation Webhooks)
1. Paste and run local gitignored `staging_phase6c_migration_0007.sql` (wraps `supabase/migrations/202612120007_phase6c_cancel_abandoned_checkout_tx.sql` with a strict `IS DISTINCT FROM 'staging'` guard in one atomic transaction).
   - Replaces **only** `public.process_razorpay_webhook_event(...)` in-place (exact 18-arg signature, empty `search_path`, `service_role`-only EXECUTE grant; preserves 100% of `202612120006`).
   - Ensures `subscription.cancelled` / `subscription.completed` webhooks transition abandoned `CREATED`/`PENDING`/`AUTHENTICATED` `payment_transactions` rows to `CANCELED` (and log `ABANDONED_CHECKOUT_CANCELED`) while leaving complimentary `BETA_GRANDFATHERED` PRO, active PRO/BUSINESS, FREE accounts, and `CAPTURED`/`FAILED` payment history 100% untouched.

### Step 2 — Update Razorpay Test-Mode Webhook Active Events
In Razorpay Dashboard (**Test Mode** -> **Account & Settings -> Webhooks** -> edit staging webhook `https://dxmzehfxadzetlhwidoc.supabase.co/functions/v1/razorpay-webhook`), ensure all lifecycle events are enabled:
- `subscription.authenticated`
- `subscription.activated`
- `subscription.charged`
- `subscription.pending`
- `subscription.halted`
- `subscription.cancelled`
- `subscription.completed`
- `subscription.updated`
- `payment.captured`
- `payment.failed`
- `invoice.paid`
- `invoice.payment_failed`

### Step 3 — Deploy Phase 6C Edge Functions to Staging ONLY
```powershell
npx supabase functions deploy billing-lifecycle --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
npx supabase functions deploy billing-checkout --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
npx supabase functions deploy razorpay-webhook --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
npx supabase functions deploy ingest-telemetry --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
```

---

## 3. Verification Commands

### A. Offline Automated Regression Suite
```powershell
& ".\.venv\Scripts\python.exe" -W default -m unittest discover -s tests -v
node --test tests/test_edge_keys_and_razorpay.test.ts
```

### B. Live Staging Phase 6C Security & Lifecycle Suite (`dxmzehfxadzetlhwidoc` ONLY)
```powershell
$env:RUN_LIVE_PHASE6C_STAGING_TESTS = "1"
$env:STAGING_SUPABASE_URL = "https://dxmzehfxadzetlhwidoc.supabase.co"
$env:STAGING_SUPABASE_PUBLISHABLE_KEY = "<staging-sb_publishable-key>"
$env:STAGING_BETA_EMAIL = "beta-staging-a@example.com"
$env:STAGING_BETA_PASSWORD = "<beta-password>"
$env:STAGING_FREE_EMAIL = "free-staging-b@example.com"
$env:STAGING_FREE_PASSWORD = "<free-password>"
$env:STAGING_PAYTEST_EMAIL = "paytest-staging-c@example.com"
$env:STAGING_PAYTEST_PASSWORD = "<paytest-password>"
$env:STAGING_RAZORPAY_WEBHOOK_SECRET = "<staging-webhook-secret>"
$env:STAGING_SUPABASE_SECRET_KEY = "<staging-sb_secret-phase6b_staging-key>"

& ".\.venv\Scripts\python.exe" -W default -m unittest tests.test_phase6c_live_staging_optional -v
```

Clean session variables immediately afterward:
```powershell
Remove-Item Env:RUN_LIVE_PHASE6C_STAGING_TESTS, Env:STAGING_SUPABASE_URL, Env:STAGING_SUPABASE_PUBLISHABLE_KEY, Env:STAGING_BETA_EMAIL, Env:STAGING_BETA_PASSWORD, Env:STAGING_FREE_EMAIL, Env:STAGING_FREE_PASSWORD, Env:STAGING_PAYTEST_EMAIL, Env:STAGING_PAYTEST_PASSWORD, Env:STAGING_RAZORPAY_WEBHOOK_SECRET, Env:STAGING_SUPABASE_SECRET_KEY -ErrorAction SilentlyContinue
```

---

## 4. Non-Destructive Phase 6C Rollback (Staging Only)

**Order matters** so no Phase 6B RPC is left referencing dropped Phase 6C functions or columns:
1. First redeploy the Phase 6B versions of `billing-checkout`, `razorpay-webhook`, and `ingest-telemetry` (from commit `a0ddb8b`) to staging, and delete `billing-lifecycle` if reverting fully to Phase 6B.
2. In the Staging SQL Editor, execute the transactional rollback below, immediately followed by re-applying the Phase 6A/6B RPC definitions (`get_effective_entitlements`, `set_user_subscription_admin`, `reserve_razorpay_checkout_slot`, `verify_and_activate_razorpay_payment`, `process_razorpay_webhook_event`) and their `service_role` grants from `202612110001`/`0002`, `202612120001`/`0002`, and `202612120003`:

```sql
BEGIN;
-- 1. Convert any Phase 6C 'EXPIRED' rows to Phase 6A/6B compatible status before restoring constraints
UPDATE public.user_subscriptions
SET status = CASE WHEN beta_grandfathered THEN 'BETA_GRANDFATHERED' ELSE 'ACTIVE' END,
    plan_code = CASE WHEN beta_grandfathered THEN 'PRO' ELSE 'FREE' END,
    billing_provider = CASE WHEN beta_grandfathered THEN 'BETA_COMPLIMENTARY' ELSE 'NONE' END
WHERE status = 'EXPIRED';

-- 2. Drop Phase 6C-only RPCs
DROP FUNCTION IF EXISTS public.sync_razorpay_subscription_snapshot(UUID, TEXT, TEXT, TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, BOOLEAN);
DROP FUNCTION IF EXISTS public.mark_superseded_subscription_canceled(UUID, TEXT, BOOLEAN, TEXT);
DROP FUNCTION IF EXISTS public.schedule_razorpay_subscription_cancellation(UUID, TEXT, TEXT, TIMESTAMPTZ, TEXT, JSONB);
DROP FUNCTION IF EXISTS public.check_device_ingest_entitlement(UUID, UUID);
DROP FUNCTION IF EXISTS public.expire_overdue_subscriptions(UUID);
DROP FUNCTION IF EXISTS public.apply_razorpay_verified_charge_v2(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, BOOLEAN, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, TIMESTAMPTZ, TEXT, TEXT, JSONB);
DROP FUNCTION IF EXISTS public.emit_billing_notification(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT);
DROP FUNCTION IF EXISTS public.sanitize_razorpay_hosted_url(TEXT);

-- 3. Drop Phase 6C-only table and columns (zero deletion of devices, credentials, telemetry, or incidents!)
DROP TABLE IF EXISTS public.billing_notifications;
ALTER TABLE public.payment_transactions
    DROP COLUMN IF EXISTS transaction_kind,
    DROP COLUMN IF EXISTS billing_period_start,
    DROP COLUMN IF EXISTS billing_period_end,
    DROP COLUMN IF EXISTS invoice_short_url;
ALTER TABLE public.user_subscriptions
    DROP CONSTRAINT IF EXISTS chk_user_subscriptions_status,
    DROP CONSTRAINT IF EXISTS chk_user_subscriptions_provider_status,
    DROP CONSTRAINT IF EXISTS chk_user_subscriptions_superseded_cancel_status,
    DROP COLUMN IF EXISTS provider_status,
    DROP COLUMN IF EXISTS next_billing_at,
    DROP COLUMN IF EXISTS canceled_at,
    DROP COLUMN IF EXISTS renewal_count,
    DROP COLUMN IF EXISTS payment_retry_url,
    DROP COLUMN IF EXISTS last_failure_code,
    DROP COLUMN IF EXISTS last_failure_reason,
    DROP COLUMN IF EXISTS superseded_subscription_id,
    DROP COLUMN IF EXISTS superseded_cancel_status,
    DROP COLUMN IF EXISTS last_reconciled_at;
ALTER TABLE public.user_subscriptions
    ADD CONSTRAINT chk_user_subscriptions_status CHECK (
        status IN ('ACTIVE', 'TRIALING', 'PAST_DUE', 'CANCELED', 'BETA_GRANDFATHERED')
    );
COMMIT;
NOTIFY pgrst, 'reload schema';
```
*(Immediately re-run `202612110001`/`0002`, `202612120001`/`0002`, and `202612120003` RPC blocks in the next SQL tab so `verify_and_activate_razorpay_payment`, `process_razorpay_webhook_event`, `reserve_razorpay_checkout_slot`, `get_effective_entitlements`, and `set_user_subscription_admin` revert cleanly to Phase 6B. Zero customer devices, telemetry, or incidents are deleted.)*
