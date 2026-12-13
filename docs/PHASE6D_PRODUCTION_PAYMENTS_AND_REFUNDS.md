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

- Apply migrations 0008 through 0015 in order.
- Migration 0008 alone is insufficient for deployment.
- Financial foreign keys use RESTRICT to prevent cascading deletion.
- Account deletion requires a separate retention and privacy workflow.
- Configure actual Razorpay test plan IDs in staging only.
- Keep live payment activation disabled until production approval.
- Local regression results do not replace hosted RLS and provider tests.
- External provider operations and database updates are not atomic.
