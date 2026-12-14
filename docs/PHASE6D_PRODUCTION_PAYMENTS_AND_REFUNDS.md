# DIGITAL BLACK BOX — Phase 6D Step 1: Dual-Mode Production Payments, Emergency Kill Switch, Refunds & Disputes

> **SAFETY STATUS**: Live payments (`RAZORPAY_LIVE_MODE_ENABLED=false`, `allow_live_mode_activation=FALSE`) and public registration (`PUBLIC_SIGNUP_ENABLED=false`) remain **DISABLED BY DEFAULT** across PostgreSQL, Supabase Edge Functions, Flask, `render.yaml`, and `Dockerfile`.
> **REMOTE OPERATIONS**: All verification procedures in this document target **isolated staging project `dxmzehfxadzetlhwidoc` ONLY**. Never modify production (`rvsehwtcjzdokivkwzti`), `.env`, Render, or live Razorpay credentials until explicit launch approval.

---

## 1. Dual-Mode Fail-Closed Payment Architecture

Digital Black Box enforces strict, symmetric environment isolation at **all three execution boundaries** (PostgreSQL, Supabase Edge Functions, and Flask):

| Environment | Allowed Mode | Default State | Cross-Mode Behavior (Fail-Closed) |
| :--- | :--- | :--- | :--- |
| `production` (or unset) | `live` (`rzp_live_*`, `razorpay_live_plan_id`, `is_test_mode=FALSE`) | **DISABLED** (`503 LIVE_PAYMENTS_DISABLED`) | Test flags (`RAZORPAY_TEST_MODE_ENABLED=true`), `rzp_test_*` keys, test plan IDs, and test webhooks (`notes.mode=test_mode`) are **permanently rejected (`403`)** |
| `staging` / `development` | `test` (`rzp_test_*`, `razorpay_test_plan_id`, `is_test_mode=TRUE`) | **DISABLED** (`503 PAYMENTS_DISABLED`) | Live flags (`RAZORPAY_LIVE_MODE_ENABLED=true`), `rzp_live_*` keys, live plan IDs, and live webhooks (`notes.mode=live`) are **permanently rejected (`403`)** |

### Database Physical Invariants (`billing_runtime_config`)
Migration `202612120008_phase6d_live_payments_and_refunds.sql` enforces three database-level `CHECK` constraints so misconfiguration is physically impossible even via direct SQL:
1. `chk_brc_no_test_in_prod`: `environment_name <> 'production' OR allow_test_mode_activation = FALSE`
2. `chk_brc_no_live_outside_prod`: `environment_name = 'production' OR allow_live_mode_activation = FALSE`
3. `chk_brc_mutually_exclusive_modes`: `NOT (allow_test_mode_activation = TRUE AND allow_live_mode_activation = TRUE)`

### Separate Live vs Test Plan IDs & Credentials
- **Database**: `subscription_plans.razorpay_live_plan_id` (nullable `TEXT`, populated strictly on production activation) is separated from `subscription_plans.razorpay_test_plan_id`.
- **Edge Function Secrets**:
  - Staging (`test`): prefers `RAZORPAY_TEST_KEY_ID` / `RAZORPAY_TEST_KEY_SECRET` / `RAZORPAY_TEST_WEBHOOK_SECRET` / `RAZORPAY_TEST_PLAN_ID_{PRO,BUSINESS}` (with fallback to `RAZORPAY_KEY_ID` / `RAZORPAY_KEY_SECRET` / `RAZORPAY_WEBHOOK_SECRET` / `RAZORPAY_PLAN_ID_{PRO,BUSINESS}`, still strictly verified to match `rzp_test_*`).
  - Production (`live`, disabled by default): prefers `RAZORPAY_LIVE_KEY_ID` / `RAZORPAY_LIVE_KEY_SECRET` / `RAZORPAY_LIVE_WEBHOOK_SECRET` / `RAZORPAY_LIVE_PLAN_ID_{PRO,BUSINESS}` (still strictly verified to match `rzp_live_*`).
- **CSP & Permissions-Policy (`app.py`)**: Razorpay Checkout domains (`checkout.razorpay.com`, `api.razorpay.com`) are permitted **only** on `/cloud/billing` when `new_checkouts_allowed` is `True`. All other routes and paused/disabled states keep strict `'self'` CSP and `payment=()`.

---

## 2. Emergency Checkout Kill Switch

Operators can immediately halt **new purchases only** without breaking active paying customers:

- **Database**: `billing_runtime_config.emergency_checkout_kill_switch = TRUE`
- **Edge Functions / Flask**: `BILLING_EMERGENCY_KILL_SWITCH=true`

| Operation | Behavior When Kill Switch = `TRUE` |
| :--- | :--- |
| New checkout (`POST /api/cloud/billing/checkout/create`, `reserve_razorpay_checkout_slot`) | **BLOCKED (`503 BILLING_CHECKOUT_PAUSED`)**; `checkout.razorpay.com` dropped from HTML & CSP |
| In-flight payment verification (`/checkout/verify`) & failure reporting (`/checkout/failure`) | **ALLOWED** |
| Subscription cancellation (`/subscription/cancel`) & status sync (`/subscription/reconcile`) | **ALLOWED** |
| Automatic renewals (`subscription.charged`), failed renewals (`subscription.pending`/`halted`) | **ALLOWED** |
| Refund (`refund.*`, `payment.refunded`) & dispute (`payment.dispute.*`) webhooks | **ALLOWED** |

---

## 3. Official Razorpay Refund & Dispute State Machine

### Refund Events (`payment_refunds` + `apply_razorpay_refund_event`)
Verified against official Razorpay Refund API (`GET /v1/refunds/:id`) and webhook specs:
- `refund.created` -> `PENDING` (records refund row; **does NOT increment** `refunded_amount_minor` or revoke access).
- `refund.failed` -> `FAILED` (records failed refund; **does NOT increment** `refunded_amount_minor` or revoke access).
- `refund.processed` / `payment.refunded` -> `PROCESSED`:
  - Upserted idempotently by `UNIQUE(provider_refund_id)`; delayed `PENDING`/`FAILED` events cannot regress a `PROCESSED` refund.
  - Cumulative `payment_transactions.refunded_amount_minor` is recomputed authoritatively as `SUM(amount_minor) WHERE status = 'PROCESSED'` (**zero double-counting**).
  - **Partial refund (`0 < refunded < amount_minor`)**: sets `payment_transactions.status = 'PARTIALLY_REFUNDED'`, records audit + notification, and **NEVER revokes** the active subscription!
  - **Full refund (`refunded >= amount_minor`, including cumulative partial refunds reaching 100%)**:
    - Sets `payment_transactions.status = 'REFUNDED'`.
    - **Historical Payment Guard**: Checks whether the account now holds a **newer** active Razorpay subscription (`external_subscription_id <> refunded_sub_id`) OR a **newer captured payment** on the same subscription. If so, marks the historical payment `REFUNDED` (`HISTORICAL_PAYMENT_FULL_REFUND`) and leaves the newer active subscription **100% untouched**!
    - **Current Active Subscription**: Non-destructively revokes paid entitlement (`FREE / EXPIRED`, or restores complimentary `BETA_GRANDFATHERED` PRO!), preserves **100%** of customer devices, telemetry, and incident snapshots, and queues `superseded_subscription_id` (`superseded_cancel_status = 'PENDING'`) so `razorpay-webhook` immediately cancels the subscription on Razorpay (`cancel_at_cycle_end: 0`) to halt future recurring charges.
    - **Late Recurring Charge Protection**: Even if an in-flight recurring charge arrives later on a previously full-refunded/dispute-lost `superseded_subscription_id`, `apply_razorpay_verified_charge_v2` records the payment for audit/reconciliation, **refuses to reactivate** the revoked plan, and flags `RETRY_PENDING` for immediate cancellation.

### Dispute Events (`payment_disputes` + `apply_razorpay_dispute_event`)
Verified against official Razorpay Dispute API (`GET /v1/disputes/:id`) and webhook specs:
- `payment.dispute.created` -> `OPEN` (preserves access while under review; notifies account & audit trail).
- `payment.dispute.under_review` -> `UNDER_REVIEW` (preserves access).
- `payment.dispute.action_required` -> `ACTION_REQUIRED` (preserves access; escalates warning notification).
- `payment.dispute.won` -> `WON` (monotonic terminal state; restores `payment_transactions.status` based on cumulative refunds; preserves active subscription; ignores delayed `OPEN`/`CLOSED` events).
- `payment.dispute.lost` -> `LOST` (monotonic terminal state; applies the exact same **Historical Payment Guard**, non-destructive revocation, `BETA_GRANDFATHERED` PRO preservation, zero data deletion, and `superseded_subscription_id` cancellation queueing as full refunds!).
- `payment.dispute.closed` -> `CLOSED` (never overwrites an already-recorded `WON` or `LOST` outcome).

---

## 4. Financial Record Retention & RLS Protections
- Both `public.payment_refunds` and `public.payment_disputes` enforce `ENABLE` + `FORCE ROW LEVEL SECURITY`.
- `authenticated`: read-only `SELECT` restricted to `owner_id = auth.uid()` (zero `INSERT`, `UPDATE`, or `DELETE`).
- `anon`: zero privileges.
- `service_role`: `SELECT, INSERT, UPDATE` only — **NO `DELETE` or `TRUNCATE`** privileges after hardening. Authorized updates remain possible; records are not strictly immutable.
- All 11 billing RPCs are `SECURITY DEFINER SET search_path = ''` with `EXECUTE` revoked from `PUBLIC`, `anon`, and `authenticated`, and granted exclusively to `service_role`.

---

## 5. Staging-Only Deployment & Verification Instructions (`dxmzehfxadzetlhwidoc` ONLY)

> **DO NOT** run these steps against production (`rvsehwtcjzdokivkwzti`).

### Step A — Apply Migration `0008` to Staging (`dxmzehfxadzetlhwidoc`)
1. Open the Supabase SQL Editor for staging project **`dxmzehfxadzetlhwidoc`**.
2. Execute the generated gitignored wrapper `staging_phase6d_migration_0008.sql` in one atomic transaction (its built-in guard aborts if `billing_runtime_config.environment_name IS DISTINCT FROM 'staging'`).
3. Verify read-only migration state in SQL Editor:
   ```sql
   SELECT environment_name, allow_test_mode_activation, allow_live_mode_activation, emergency_checkout_kill_switch
   FROM public.billing_runtime_config;
   -- Expected: staging | true | false | false

   SELECT plan_code, razorpay_test_plan_id, razorpay_live_plan_id
   FROM public.subscription_plans ORDER BY sort_order;

   SELECT tablename, rowsecurity, forcerowsecurity
   FROM pg_tables
   WHERE schemaname = 'public' AND tablename IN ('payment_refunds', 'payment_disputes');
   -- Expected: rowsecurity = true, forcerowsecurity = true for both
   ```

### Step B — Redeploy Updated Edge Functions to Staging ONLY
```powershell
npx supabase functions deploy billing-checkout --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
npx supabase functions deploy billing-lifecycle --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
npx supabase functions deploy razorpay-webhook --project-ref dxmzehfxadzetlhwidoc --no-verify-jwt
```
Confirm staging secrets still have:
- `BILLING_ENVIRONMENT=staging`
- `RAZORPAY_TEST_MODE_ENABLED=true`
- `RAZORPAY_LIVE_MODE_ENABLED=false` (or unset)
- `BILLING_EMERGENCY_KILL_SWITCH=false` (or unset)

### Step C — Enable Refund & Dispute Events in Razorpay Test-Mode Webhook Settings
In Razorpay Dashboard (**Test Mode** -> Webhooks), enable:
- `refund.created`, `refund.processed`, `refund.failed`, `payment.refunded`
- `payment.dispute.created`, `payment.dispute.under_review`, `payment.dispute.action_required`, `payment.dispute.won`, `payment.dispute.lost`, `payment.dispute.closed`

### Step D — Verify Staging & Clean Up Disposable Test Accounts
1. Run staging live tests strictly against `dxmzehfxadzetlhwidoc` using disposable test accounts (`paytest-staging-c@example.com`).
2. Verify emergency kill switch toggle (`BILLING_EMERGENCY_KILL_SWITCH=true`) blocks new checkout with `503 BILLING_CHECKOUT_PAUSED` while allowing `/subscription/cancel`, `/subscription/reconcile`, and webhooks, then reset to `false`.
3. Cancel all disposable Razorpay test subscriptions and run staging cleanup SQL afterwards.


## Phase 6D Security Hardening Addendum

- Apply migrations `202612120008` through `202612120015` in order (on a fresh Phase 6A production database, apply `202612120001` through `202612120015` sequentially).
- Migration `0008` alone is insufficient for deployment.
- Financial foreign keys use `ON DELETE RESTRICT` to prevent cascading deletion.
- Account deletion requires a separate retention and privacy workflow for paid accounts.
- Configure actual Razorpay test plan IDs in staging only (`razorpay_live_plan_id` remains `NULL` until live launch approval).
- Keep live payment activation (`allow_live_mode_activation = FALSE`, `RAZORPAY_LIVE_MODE_ENABLED = false`) and public signup (`PUBLIC_SIGNUP_ENABLED = false`) disabled until explicit production approval.
- Local regression results do not replace hosted RLS and provider tests.
- External provider operations and database updates are not atomic.

---

## 6. Completed Staging Verification Evidence (`dxmzehfxadzetlhwidoc`)

Recorded against branch `phase6d-production-launch` (base commit `1876c7e`, latest pushed hardening commit `f5c36c8`, plus draft legal page updates staged for review). All live tests were strictly confined to staging project **`dxmzehfxadzetlhwidoc`** and Razorpay **Test Mode (`rzp_test_*`)**; production (`rvsehwtcjzdokivkwzti`) remained completely untouched.

### 6.1 Offline, Unit & Local PostgreSQL 19 Automated Verification
| Suite | Scope | Result |
| :--- | :--- | :--- |
| Python Regression Suite (`unittest`) | Phases 1–6D, public/private isolation, CSRF, CSP, checkout, refunds, disputes, legal drafts (default env & `APP_MODE=cloud_public; FORCE_HTTPS=1`) | **PASS (122/122)** |
| Deno Type Check (`deno check`) | All 11 Edge Function `.ts` modules & shared helpers | **PASS (11/11)** |
| Deno Security Unit Tests (`deno test`) | `test_phase6d_billing_guard.test.ts` + `test_phase6d_charge_retry.test.ts` | **PASS (26/26)** |
| Node.js Verification (`node --test`) | `test_edge_keys_and_razorpay.test.ts` + `test_phase6d_frontend_checkout.mjs` | **PASS (27/27)** |
| Local PostgreSQL 19.0 (`PGlite` WASM) | Full schema `0001`–`0015` (`6/6`), Phase 6D refund/dispute/mode-isolation (`11/11`), Phase 6C lifecycle simulation (`14/14`), staging closure SQL wrappers & `0013`–`0015` parity (`4/4`, `12/12` + `6/6`) | **PASS (35/35)** |
| Closure & Recovery Runner Tests | `test_closure_runner_offline.py` (`6/6`) + `test_recover_partial_refund_offline.py` (`6/6`) | **PASS (12/12)** |

### 6.2 Hosted Staging Verification (`dxmzehfxadzetlhwidoc` + Razorpay Test Mode)
| Verification Item | Exact Evidence & Outcome | Status |
| :--- | :--- | :--- |
| **PostgreSQL Backup & Restore** | Logical backup taken and local restore inspected prior to staging migrations | **PASS** |
| **Staging Migrations (`0008`–`0015`)** | Applied atomically via single-transaction staging-guarded wrapper `staging_phase6d_migrations_0009_0015.sql` on top of `0008`; `billing_runtime_config = (staging, test=true, live=false, kill_switch=false)`; **all 12 parity checks including all 6 checks for `0013`–`0015` (`MIG_0013A`–`MIG_0013D`, `MIG_0014`, `MIG_0015`) confirmed PASS on hosted `dxmzehfxadzetlhwidoc`** | **PASS (12/12)** |
| **Edge Function Redeployment** | `billing-checkout`, `billing-lifecycle`, and `razorpay-webhook` deployed to `dxmzehfxadzetlhwidoc` with `--no-verify-jwt`; opaque `sb_secret_` (`phase6b_staging`) & ECC P-256 JWT auth verified | **PASS** |
| **Razorpay Test Webhook Config** | Updated to **20 active events** including `refund.created`, `refund.processed`, `refund.failed`, `payment.refunded`, and all 6 `payment.dispute.*` events | **PASS** |
| **Local Staging Flask Server (5055)** | Verified `/cloud/billing` reachability, test-mode-only config, live payments OFF, public signup OFF | **PASS** |
| **Checkout, Activation & Reconciliation** | `paytest-staging-c@example.com` activated `PRO / ACTIVE` via Razorpay Test Mode (`pay_UBbPIq6WHYkJsx`, `29900` paise INR); Razorpay reconciliation confirmed `ACTIVE`; zero duplicate payment IDs | **PASS** |
| **Emergency Checkout Kill Switch** | Confirmed `service_role` is strictly `SELECT`-only on `billing_runtime_config` (`PATCH` rejected with HTTP `403`). Operator toggled `emergency_checkout_kill_switch = TRUE` via staging-guarded SQL Editor: DB `assert_billing_runtime_mode('NEW_CHECKOUT','test')` raised `BILLING_CHECKOUT_PAUSED`, `billing-checkout` failed closed (`HTTP 503`), `LIFECYCLE` / `reconcile_subscription` remained operational (`HTTP 200`). Restored cleanly to `FALSE` and re-verified `NEW_CHECKOUT` (`HTTP 200`) | **PASS** |
| **Partial Refund & Authoritative API Recovery** | Pre-webhook partial test refund `rfnd_UBr9Jttpb2kxQM` (`10000` paise on `pay_UBbPIq6WHYkJsx`) recovered via GET-only Razorpay Test API verification + existing `public.apply_razorpay_refund_event` RPC + idempotency replay: `payment_refunds` = 1 row `PROCESSED`, `payment_transactions` = `PARTIALLY_REFUNDED` (`10000` paise), `PRO` remained `ACTIVE`, zero duplicate refund or audit entries | **PASS** |
| **Remaining Full Refund, Live Webhook & Auto-Cancellation** | Remaining ₹199 (`19900` paise) refunded in Razorpay Test Mode -> live `refund.processed` webhook transitioned `pay_UBbPIq6WHYkJsx` to `REFUNDED` (`29900` paise cumulative, zero double-counting), non-destructively moved account to `FREE / EXPIRED`, automatically canceled the Razorpay test subscription, and preserved all devices & financial audit logs | **PASS** |
| **Staging Cleanup & Account Restoration** | Executed staging-guarded `staging_phase6d_cleanup.sql`: all 3 staging accounts restored (`beta-staging-a@example.com` = `PRO / BETA_GRANDFATHERED`, `free-staging-b@example.com` = `FREE / ACTIVE`, `paytest-staging-c@example.com` = `FREE / ACTIVE`), zero active test subscriptions remaining, zero deletions of financial audit records | **PASS** |

---

## 7. Hosted Dispute Verification Limitations (Accurate Disclosure)

- **Verified End-to-End Locally (PostgreSQL 19 + Deno/Node/Python)**:
  - All 6 dispute states (`OPEN`, `UNDER_REVIEW`, `ACTION_REQUIRED`, `WON`, `LOST`, `CLOSED`), monotonic terminal protection, Historical Payment Guard, non-destructive revocation on `LOST`, `BETA_GRANDFATHERED` PRO preservation, late recurring charge blocking, and `cancelVerifiedSuperseded` queueing are verified on real PostgreSQL 19.0 and Edge Function unit tests.
  - All 6 `payment.dispute.*` webhook events are subscribed in Razorpay Test Mode, and `public.payment_disputes` (with `ENABLE + FORCE RLS` and least-privilege grants) plus `apply_razorpay_dispute_event` are deployed on staging `dxmzehfxadzetlhwidoc`.
- **Hosted Sandbox Limitation**:
  - Razorpay's standard Test Mode does **not** provide a self-service API or Dashboard action to create synthetic dispute objects (`disp_*`) against test payments.
  - Because `razorpay-webhook/index.ts` intentionally refuses unverified payloads and independently queries `GET https://api.razorpay.com/v1/disputes/:id`, locally forged dispute webhooks fail closed at Razorpay API verification by design.
  - Therefore, a live Razorpay-originated `payment.dispute.*` webhook delivery + live `GET /v1/disputes/:id` round-trip has **not** been executed against Razorpay's hosted Test Mode sandbox.
- **Operational Mitigation**:
  - Dispute processing shares the exact same signature verification, environment/mode-isolation guard, advisory locking, Historical Payment Guard, non-destructive downgrade, and `cancelVerifiedSuperseded` path that was verified live on staging for refunds and cancellations.
  - Operators must inspect `payment_webhook_events` and `payment_disputes` on the first real dispute (or if Razorpay Support provisions a sandbox dispute fixture), with `emergency_checkout_kill_switch` and Razorpay Dashboard reconciliation available as immediate fallbacks.

---

## 8. Migration Parity Confirmation (`0013`–`0015`) — HOSTED CONFIRMED (6/6 PASS)

Migrations `0009` through `0015` were bundled verbatim inside the single-transaction script `staging_phase6d_migrations_0009_0015.sql` (`BEGIN; ... COMMIT;`), and all **6** read-only parity checks (`staging_phase6d_parity_0013_0015.sql`) returned **`PASS`** directly on hosted staging project `dxmzehfxadzetlhwidoc`:
- **`MIG_0013A_FINALIZE_CHECKOUT_MODE_ISOLATION` — PASS**: `finalize_razorpay_checkout_slot` enforces payment & subscription mode isolation.
- **`MIG_0013B_SCHEDULE_CANCEL_MODE_ISOLATION` — PASS**: `schedule_razorpay_subscription_cancellation` enforces `SUBSCRIPTION_ENVIRONMENT_MISMATCH`.
- **`MIG_0013C_SYNC_SNAPSHOT_MODE_ISOLATION` — PASS**: `sync_razorpay_subscription_snapshot` enforces `billing_provider` & mode isolation.
- **`MIG_0013D_MARK_SUPERSEDED_MODE_VERIFICATION` — PASS**: `mark_superseded_subscription_canceled` verifies historical & current mode isolation.
- **`MIG_0014_EXPIRY_RPC_SECURITY` — PASS**: `expire_overdue_subscriptions(UUID)` revoked from `PUBLIC`/`anon`/`authenticated`; `service_role`-only `EXECUTE`.
- **`MIG_0015_EXPIRY_MODE_ISOLATION` — PASS**: `expire_overdue_subscriptions(UUID)` validates `billing_runtime_config.environment_name` (`INVALID_BILLING_ENVIRONMENT`) and filters `us.is_test_subscription = v_expiry_is_test`.

Full sign-off record, production dark-launch sequence, and rollback procedures are documented in `docs/PHASE6D_STAGING_SIGNOFF_AND_DARK_LAUNCH.md`.

---

## 9. Production Dark-Launch Deployment Plan (`rvsehwtcjzdokivkwzti` + Render)

> **STRICT DARK-LAUNCH INVARIANT**: Production dark-launch deploys the hardened Phase 6B–6D schema, Edge Functions, and Flask code **with real payments DISABLED (`allow_live_mode_activation=FALSE`, `RAZORPAY_LIVE_MODE_ENABLED=false`, `RAZORPAY_TEST_MODE_ENABLED=false`) and public signup DISABLED (`PUBLIC_SIGNUP_ENABLED=false`)**. No live Razorpay credentials or live plan IDs are activated during dark launch.

### Phase 0 — Pre-Flight & Mandatory Backup (Zero Mutations)
1. **Confirm Git & Code Readiness**: Merge verified `phase6d-production-launch` (including finalized legal pages if ready, or keep `DRAFT` banners clearly shown while `PUBLIC_SIGNUP_ENABLED=false`) into the Render deployment branch (`saas-v1`) only after operator approval and a clean secret scan.
2. **Capture Full Production Database Backup (`rvsehwtcjzdokivkwzti`)**:
   - Export logical schema + data dumps (`npx supabase db dump --db-url $env:PROD_DB_URL ...`) into an encrypted offline backup folder outside the repository.
   - Verify restore of the production backup into an isolated local PostgreSQL instance before running any DDL.
   - Record baseline production row counts (`profiles`, `devices`, `device_credentials`, `telemetry_batches`, `incidents`, `incident_events`, `incident_snapshots`, `user_subscriptions`, `subscription_audit_logs`).

### Phase 1 — Atomic Production Database Migration (`202612120001`–`202612120015`)
1. Production currently runs Phase 2 (`202612100001`–`0002`) + Phase 6A (`202612110001`–`0002`).
2. Prepare a production-guarded single-transaction SQL wrapper applying **`202612120001` through `202612120015` in exact numerical order** followed by `NOTIFY pgrst, 'reload schema';`.
   - Guard checks that `public.subscription_plans` exists and aborts if any `staging` marker exists.
   - Verify the exact wrapper against a restored local copy of production first.
3. Run read-only post-migration verification on `rvsehwtcjzdokivkwzti`:
   - `billing_runtime_config`: `environment_name = 'production'`, `allow_test_mode_activation = FALSE`, `allow_live_mode_activation = FALSE`, `emergency_checkout_kill_switch = FALSE`.
   - `subscription_plans`: `razorpay_test_plan_id IS NULL` and `razorpay_live_plan_id IS NULL`.
   - All `0008`–`0015` parity checks (`MIG_0008` through `MIG_0015`, including `MIG_0013A`–`MIG_0013D`, `ON DELETE RESTRICT`, `FORCE RLS`, and `service_role`-only grants on `billing_runtime_config` (`SELECT`), `expire_overdue_subscriptions`, `verify_and_activate_razorpay_payment`, `sanitize_razorpay_hosted_url`).
   - 100% of pre-existing baseline rows (`profiles`, `devices`, `Primary-Laptop`, `BETA_GRANDFATHERED` subscriptions, `incidents`, `incident_snapshots`) unchanged.

### Phase 2 — Supabase Edge Functions Rollout (`rvsehwtcjzdokivkwzti`)
1. Verify production Edge Function secrets BEFORE deploying:
   - `BILLING_ENVIRONMENT=production`
   - `RAZORPAY_TEST_MODE_ENABLED=false` (or unset)
   - `RAZORPAY_LIVE_MODE_ENABLED=false` (or unset)
   - `BILLING_EMERGENCY_KILL_SWITCH=false`
   - Confirm **zero** `rzp_test_*` keys exist in production secrets; do **not** configure `rzp_live_*` yet during dark launch.
2. Deploy Edge Functions with `--no-verify-jwt` (matching `supabase/config.toml`; user JWTs are verified directly against Supabase Auth inside `_shared/supabase.ts`, supporting both legacy HS256 and ECC P-256):
   - Core fleet functions first (verify `Primary-Laptop` ingestion immediately after):
     `ingest-telemetry`, `pair-device`, `device-manage`
   - Dark-launched billing functions (fail-closed `503 LIVE_PAYMENTS_DISABLED`):
     `billing-checkout`, `billing-lifecycle`, `razorpay-webhook`

### Phase 3 — Render Web Application Deployment (`digital-black-box-cloud`)
1. Confirm Render environment variables match `render.yaml` dark-launch defaults:
   - `APP_MODE=cloud_public`, `PUBLIC_SIGNUP_ENABLED=false`, `BILLING_ENFORCEMENT_MODE=beta_grandfather`
   - `BILLING_ENVIRONMENT=production`, `RAZORPAY_TEST_MODE_ENABLED=false`, `RAZORPAY_LIVE_MODE_ENABLED=false`, `BILLING_EMERGENCY_KILL_SWITCH=false`
   - `FORCE_HTTPS=1`, `TRUST_PROXY_COUNT=1`, `APP_RATE_LIMIT_ENABLED=1`, `FLASK_DEBUG=0`, `BLACKBOX_CLOUD_SYNC_ENABLED=0`
   - Existing `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, `APP_BASE_URL`, and `FLASK_SECRET_KEY` untouched.
2. Trigger **Manual Deploy** in Render Dashboard (`autoDeploy` remains `false`).

### Phase 4 — Read-Only Dark-Launch Verification Smoke Tests
1. `GET /healthz` -> HTTP `200`, `{"status":"ok","mode":"cloud_public"}`.
2. `GET /auth/register` -> Closed Beta notice; `POST /auth/register` -> rejected (`403`).
3. `GET /pricing`, `/privacy`, `/terms`, `/refund-policy` -> render cleanly with dark forensic theme and strict `'self'` CSP (zero `checkout.razorpay.com` script tags when payments are disabled).
4. Existing beta account login -> `/cloud`, `/cloud/devices` (`Primary-Laptop` syncing), `/cloud/monitoring`, `/cloud/incidents` (Time Machine + PDF/JSON reports), and `/cloud/billing` (`PRO / BETA_GRANDFATHERED`, live payments disabled, checkout blocked fail-closed).
5. Direct probe of `POST /functions/v1/billing-checkout` and `POST /functions/v1/razorpay-webhook` -> confirm fail-closed rejection (`503 LIVE_PAYMENTS_DISABLED` / `401` or `503`), zero test-mode activation possible.
6. Confirm Windows Agent `v2.1.1` on `Primary-Laptop` continues syncing telemetry without restart or re-pairing.

### Phase 5 — Non-Destructive Dark-Launch Rollback Procedure
1. **Render**: Instant Dashboard rollback to prior Phase 6A deploy (`PUBLIC_SIGNUP_ENABLED=false`).
2. **Edge Functions**: Re-deploy prior Phase 6A commit (`4457c4c`) for `device-manage`, `pair-device`, `ingest-telemetry`; keep billing functions disabled (`RAZORPAY_LIVE_MODE_ENABLED=false`) or undeploy them.
3. **Database**: Because dark-launch migrations `202612120001`–`0015` are additive and backward-compatible with Phase 6A (`allow_live_mode_activation=FALSE`, `allow_test_mode_activation=FALSE`), an emergency web/Edge rollback requires **no destructive SQL rollback**. Only if a full schema revert is ever required, restore from the verified Phase 0 backup during a scheduled maintenance window.

---

## 10. Remaining Legal Information Required From Operator

Before removing `DRAFT` banners, opening `PUBLIC_SIGNUP_ENABLED=true`, or enabling live Razorpay payments, provide the following items to complete `templates/public_privacy.html`, `templates/public_terms.html`, and `templates/public_refund_policy.html`:

1. **Merchant / Service Operator / Data Controller Legal Name** (Individual proprietor or registered company name — Privacy §1, Terms §1, Refund §1).
2. **Registered Business Address & Country** (Privacy §1, Refund §1).
3. **Privacy, Support & Legal Contact Email** (Privacy §1 & §7, Terms §1 & §9).
4. **Security & Abuse Contact Email** (Privacy §1 — may be the same monitored inbox or a dedicated `security@` alias).
5. **Billing & Refund Support Email** (Refund §1, §5, §6).
6. **Grievance / Escalation Officer Name & Email** (Refund §1 — required for India e-commerce / Razorpay live KYC compliance).
7. **Governing Law & Jurisdiction / Venue** (Terms §1 — e.g., Laws of India, courts of `[City, State]`).
8. **Approved Refund Eligibility Window** (Refund §1 — e.g., 7 days from initial charge, or operator-selected policy).
9. **Confirmed Bank / Card Refund Settlement Timeline** (Refund §5 — confirm standard Razorpay `5–7 business days` settlement wording).
10. **Effective Date** (Privacy §1, Terms §1, Refund §1).
11. **Counsel-Approved Warranty Disclaimer, Liability Cap & Indemnification Clauses** (Terms §10).
12. **Razorpay Live KYC Alignment (Operational)**: Confirmation of merchant entity display name and GST status (GSTIN if applicable, or unregistered below-threshold confirmation) matching Razorpay Live account onboarding.
