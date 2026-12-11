-- =============================================================================
-- DIGITAL BLACK BOX — PHASE 6B RAZORPAY PAYMENTS RLS & LEAST-PRIVILEGE GRANTS
-- Targeted per-object revocations only (never schema-wide revocations).
-- Security invariants:
--   * `anon` has ZERO privileges on all payment tables, runtime config, and RPCs.
--   * `authenticated` has column-scoped SELECT ONLY on own `payment_transactions`
--     (ZERO INSERT/UPDATE/DELETE) and ZERO access to `billing_webhook_events`,
--     `billing_runtime_config`, or any Phase 6B payment RPC.
--   * `service_role` has least-privilege SELECT/INSERT/UPDATE (ZERO DELETE) on
--     `payment_transactions` and `billing_webhook_events`, SELECT ONLY on
--     `billing_runtime_config` (so Edge Functions cannot even mutate the
--     production/staging environment guard!), and EXECUTE on the 5 Phase 6B RPCs.
-- DO NOT EXECUTE AGAINST PRODUCTION SUPABASE WITHOUT EXPLICIT OPERATOR APPROVAL.
-- =============================================================================

-- 1. ENABLE & FORCE ROW LEVEL SECURITY
ALTER TABLE public.billing_runtime_config ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.payment_transactions   ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.billing_webhook_events ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.billing_runtime_config FORCE ROW LEVEL SECURITY;
ALTER TABLE public.payment_transactions   FORCE ROW LEVEL SECURITY;
ALTER TABLE public.billing_webhook_events FORCE ROW LEVEL SECURITY;

-- 2. TARGETED PER-OBJECT PRIVILEGE REVOCATIONS
REVOKE ALL ON TABLE public.billing_runtime_config FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.payment_transactions   FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.billing_webhook_events FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.reserve_razorpay_checkout_slot(
    UUID, TEXT, TEXT
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.finalize_razorpay_checkout_slot(
    UUID, UUID, TEXT, BOOLEAN, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.verify_and_activate_razorpay_payment(
    UUID, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, BOOLEAN, BOOLEAN,
    TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.record_razorpay_payment_failure(
    UUID, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.process_razorpay_webhook_event(
    TEXT, TEXT, TEXT, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, TEXT, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

-- 3. EXPLICIT SCHEMA & LEAST-PRIVILEGE GRANTS FOR `service_role` (EDGE FUNCTIONS ONLY)
GRANT USAGE ON SCHEMA public TO service_role;
GRANT USAGE ON SCHEMA public TO authenticated;

-- `billing_runtime_config` is READ-ONLY even for `service_role` (only DBA/SQL Editor can toggle staging!)
GRANT SELECT ON TABLE public.billing_runtime_config TO service_role;
GRANT SELECT, INSERT, UPDATE ON TABLE public.payment_transactions   TO service_role;
GRANT SELECT, INSERT, UPDATE ON TABLE public.billing_webhook_events TO service_role;

GRANT EXECUTE ON FUNCTION public.reserve_razorpay_checkout_slot(
    UUID, TEXT, TEXT
) TO service_role;

GRANT EXECUTE ON FUNCTION public.finalize_razorpay_checkout_slot(
    UUID, UUID, TEXT, BOOLEAN, TEXT, TEXT, JSONB
) TO service_role;

GRANT EXECUTE ON FUNCTION public.verify_and_activate_razorpay_payment(
    UUID, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, BOOLEAN, BOOLEAN,
    TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) TO service_role;

GRANT EXECUTE ON FUNCTION public.record_razorpay_payment_failure(
    UUID, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB
) TO service_role;

GRANT EXECUTE ON FUNCTION public.process_razorpay_webhook_event(
    TEXT, TEXT, TEXT, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, TEXT, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) TO service_role;

-- 4. MINIMUM READ-ONLY GRANTS FOR `authenticated` CUSTOMERS (ZERO WRITE GRANTS!)
GRANT SELECT (
    id,
    owner_id,
    plan_code,
    billing_provider,
    is_test_mode,
    provider_plan_id,
    provider_subscription_id,
    provider_invoice_id,
    provider_payment_id,
    amount_minor,
    currency_code,
    status,
    signature_verified,
    provider_status_verified,
    failure_code,
    failure_reason,
    created_at,
    updated_at
) ON TABLE public.payment_transactions TO authenticated;

-- 5. MULTI-TENANT RLS POLICIES (Strict tenant isolation; zero customer access to webhooks/runtime config)
DROP POLICY IF EXISTS payment_transactions_select_own ON public.payment_transactions;
CREATE POLICY payment_transactions_select_own ON public.payment_transactions
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());
