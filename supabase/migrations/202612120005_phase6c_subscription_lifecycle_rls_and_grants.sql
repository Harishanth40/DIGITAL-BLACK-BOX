-- =============================================================================
-- DIGITAL BLACK BOX — PHASE 6C SUBSCRIPTION LIFECYCLE RLS & LEAST-PRIVILEGE GRANTS
-- Targeted per-object revocations only (never schema-wide revocations).
-- Security invariants:
--   * `anon` has ZERO privileges on `billing_notifications` and all Phase 6C RPCs.
--   * `authenticated` has:
--       - Column-scoped SELECT on safe lifecycle columns of own `user_subscriptions`
--         (NEVER `external_customer_id`, `superseded_subscription_id`, or write grants!).
--       - Column-scoped SELECT on new `payment_transactions` receipt/cycle columns.
--       - Row-scoped SELECT and column-scoped `UPDATE (read_at)` ONLY on own
--         `billing_notifications` (ZERO INSERT/DELETE, ZERO title/message tampering!).
--       - ZERO EXECUTE grants on any Phase 6C write or reconciliation RPC.
--   * `service_role` has least-privilege SELECT/INSERT/UPDATE (ZERO DELETE) on
--     `billing_notifications` and EXECUTE strictly on Phase 6C RPCs.
-- DO NOT EXECUTE AGAINST PRODUCTION SUPABASE WITHOUT EXPLICIT OPERATOR APPROVAL.
-- =============================================================================

-- 1. ENABLE & FORCE ROW LEVEL SECURITY ON NEW TABLE
ALTER TABLE public.billing_notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.billing_notifications FORCE ROW LEVEL SECURITY;

-- 2. TARGETED PER-OBJECT PRIVILEGE REVOCATIONS
REVOKE ALL ON TABLE public.billing_notifications FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.sanitize_razorpay_hosted_url(TEXT)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.emit_billing_notification(
    UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.get_effective_entitlements(UUID)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.set_user_subscription_admin(
    UUID, TEXT, TEXT, BOOLEAN, TEXT, TEXT, TEXT, TEXT
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.reserve_razorpay_checkout_slot(
    UUID, TEXT, TEXT
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.apply_razorpay_verified_charge_v2(
    UUID, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, BOOLEAN, BOOLEAN,
    TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, TIMESTAMPTZ, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.verify_and_activate_razorpay_payment(
    UUID, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, BOOLEAN, BOOLEAN,
    TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.expire_overdue_subscriptions(UUID)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.check_device_ingest_entitlement(UUID, UUID)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.schedule_razorpay_subscription_cancellation(
    UUID, TEXT, TEXT, TIMESTAMPTZ, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.mark_superseded_subscription_canceled(
    UUID, TEXT, BOOLEAN, TEXT
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.sync_razorpay_subscription_snapshot(
    UUID, TEXT, TEXT, TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, BOOLEAN
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.record_razorpay_payment_failure(
    UUID, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.process_razorpay_webhook_event(
    TEXT, TEXT, TEXT, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, TEXT, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated, service_role;

-- 3. EXPLICIT LEAST-PRIVILEGE GRANTS FOR `service_role` (EDGE FUNCTIONS ONLY)
GRANT USAGE ON SCHEMA public TO service_role;
GRANT USAGE ON SCHEMA public TO authenticated;

GRANT SELECT, INSERT, UPDATE ON TABLE public.billing_notifications TO service_role;

GRANT EXECUTE ON FUNCTION public.sanitize_razorpay_hosted_url(TEXT) TO service_role;

GRANT EXECUTE ON FUNCTION public.emit_billing_notification(
    UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT
) TO service_role;

GRANT EXECUTE ON FUNCTION public.get_effective_entitlements(UUID) TO service_role;

GRANT EXECUTE ON FUNCTION public.set_user_subscription_admin(
    UUID, TEXT, TEXT, BOOLEAN, TEXT, TEXT, TEXT, TEXT
) TO service_role;

GRANT EXECUTE ON FUNCTION public.reserve_razorpay_checkout_slot(
    UUID, TEXT, TEXT
) TO service_role;

GRANT EXECUTE ON FUNCTION public.apply_razorpay_verified_charge_v2(
    UUID, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, BOOLEAN, BOOLEAN,
    TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, TIMESTAMPTZ, TEXT, TEXT, JSONB
) TO service_role;

GRANT EXECUTE ON FUNCTION public.verify_and_activate_razorpay_payment(
    UUID, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, BOOLEAN, BOOLEAN,
    TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) TO service_role;

GRANT EXECUTE ON FUNCTION public.expire_overdue_subscriptions(UUID) TO service_role;

GRANT EXECUTE ON FUNCTION public.check_device_ingest_entitlement(UUID, UUID) TO service_role;

GRANT EXECUTE ON FUNCTION public.schedule_razorpay_subscription_cancellation(
    UUID, TEXT, TEXT, TIMESTAMPTZ, TEXT, JSONB
) TO service_role;

GRANT EXECUTE ON FUNCTION public.mark_superseded_subscription_canceled(
    UUID, TEXT, BOOLEAN, TEXT
) TO service_role;

GRANT EXECUTE ON FUNCTION public.sync_razorpay_subscription_snapshot(
    UUID, TEXT, TEXT, TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, BOOLEAN
) TO service_role;

GRANT EXECUTE ON FUNCTION public.record_razorpay_payment_failure(
    UUID, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB
) TO service_role;

GRANT EXECUTE ON FUNCTION public.process_razorpay_webhook_event(
    TEXT, TEXT, TEXT, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT, TEXT, TEXT,
    INTEGER, TEXT, BOOLEAN, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, JSONB
) TO service_role;

-- 4. MINIMUM COLUMN-SCOPED GRANTS FOR `authenticated` CUSTOMERS
GRANT SELECT (
    provider_status,
    next_billing_at,
    canceled_at,
    renewal_count,
    payment_retry_url,
    last_failure_code,
    last_failure_reason,
    superseded_cancel_status,
    last_reconciled_at
) ON TABLE public.user_subscriptions TO authenticated;

GRANT SELECT (
    transaction_kind,
    billing_period_start,
    billing_period_end,
    invoice_short_url
) ON TABLE public.payment_transactions TO authenticated;

GRANT SELECT (
    id,
    owner_id,
    event_key,
    category,
    severity,
    title,
    message,
    action_url,
    read_at,
    created_at
) ON TABLE public.billing_notifications TO authenticated;

-- Customers can ONLY mark their own notifications as read (`read_at`) — NEVER edit content or insert/delete!
GRANT UPDATE (read_at) ON TABLE public.billing_notifications TO authenticated;

-- 5. MULTI-TENANT RLS POLICIES ON `public.billing_notifications`
DROP POLICY IF EXISTS billing_notifications_select_own ON public.billing_notifications;
CREATE POLICY billing_notifications_select_own ON public.billing_notifications
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid());

DROP POLICY IF EXISTS billing_notifications_mark_read_own ON public.billing_notifications;
CREATE POLICY billing_notifications_mark_read_own ON public.billing_notifications
    FOR UPDATE TO authenticated
    USING (owner_id = auth.uid())
    WITH CHECK (owner_id = auth.uid());
