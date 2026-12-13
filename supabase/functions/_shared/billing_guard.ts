// Phase 6D: DB runtime preflight and guarded superseded cancellation.
import type { initAdminContext } from "./supabase.ts";
import { cancelRazorpaySubscription, isValidRazorpaySubscriptionId, razorpayApiRequest, type BillingMode } from "./razorpay.ts";

type Admin = Extract<ReturnType<typeof initAdminContext>, { ok: true }>["admin"];
type Gate = { ok: true } | { ok: false; status: number; errorCode: string; error: string };
const unavailable = (): Gate => ({ ok: false, status: 503, errorCode: "BILLING_PREFLIGHT_UNAVAILABLE", error: "Billing validation temporarily unavailable." });
const mismatch = (): Gate => ({ ok: false, status: 409, errorCode: "BILLING_IDENTITY_OR_MODE_MISMATCH", error: "Billing identity or mode could not be verified." });

export async function checkBillingDatabaseMode(admin: Admin, mode: BillingMode, operation: "LIFECYCLE" | "NEW_CHECKOUT" = "LIFECYCLE"): Promise<Gate> {
  const { data, error } = await admin.rpc("assert_billing_runtime_mode", { p_operation: operation, p_expected_mode: mode });
  if (error || !Array.isArray(data) || data.length !== 1 || data[0].is_test_mode !== (mode === "test")) return unavailable();
  return { ok: true };
}

export function providerSubscriptionMatches(data: Record<string, unknown>, subscriptionId: string, ownerId: string): boolean {
  const notes = data.notes as Record<string, unknown> | undefined;
  return data.id === subscriptionId && notes?.owner_id === ownerId;
}

// A local read-only preflight plus provider ownership check must precede the external POST.
// SQL mutation guards remain necessary: these network operations are not a DB transaction.
export async function cancelVerifiedSuperseded(
  admin: Admin, keyId: string, keySecret: string, ownerId: string, subscriptionId: string, mode: BillingMode,
): Promise<Gate> {
  if (!isValidRazorpaySubscriptionId(subscriptionId) || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(ownerId)) return mismatch();
  const gate = await checkBillingDatabaseMode(admin, mode);
  if (!gate.ok) return gate;
  const test = mode === "test";
  const { data: sub, error: subErr } = await admin.from("user_subscriptions")
    .select("billing_provider,external_subscription_id,is_test_subscription,superseded_subscription_id,superseded_cancel_status")
    .eq("owner_id", ownerId).maybeSingle();
  if (subErr) return unavailable();
  if (!sub || sub.superseded_subscription_id !== subscriptionId || sub.external_subscription_id === subscriptionId ||
      (sub.billing_provider === "RAZORPAY" && sub.external_subscription_id && sub.is_test_subscription !== test)) return mismatch();
  const { data: history, error: histErr } = await admin.from("payment_transactions").select("id")
    .eq("provider_subscription_id", subscriptionId).eq("owner_id", ownerId).eq("is_test_mode", test).eq("billing_provider", "RAZORPAY").limit(1);
  const { data: conflicts, error: conflictErr } = await admin.from("payment_transactions").select("id")
    .eq("provider_subscription_id", subscriptionId)
    .or(`owner_id.neq.${ownerId},is_test_mode.neq.${test},is_test_mode.is.null,billing_provider.neq.RAZORPAY,billing_provider.is.null`).limit(1);
  const { data: active, error: activeErr } = await admin.from("user_subscriptions").select("owner_id")
    .eq("external_subscription_id", subscriptionId).limit(1);
  if (histErr || conflictErr || activeErr) return unavailable();
  if (!history?.length || conflicts?.length || active?.length) return mismatch();
  if (sub.superseded_cancel_status === "CANCELED") return { ok: true };
  if (!["PENDING", "RETRY_PENDING"].includes(sub.superseded_cancel_status)) return mismatch();
  const remote = await razorpayApiRequest("GET", `/subscriptions/${encodeURIComponent(subscriptionId)}`, keyId, keySecret, undefined, mode);
  if (!remote.ok) return unavailable();
  if (!providerSubscriptionMatches(remote.data, subscriptionId, ownerId)) return mismatch();
  const canceled = await cancelRazorpaySubscription(keyId, keySecret, subscriptionId, false, mode);
  const { data: marked, error: markErr } = await admin.rpc("mark_superseded_subscription_canceled", {
    p_owner_id: ownerId, p_superseded_subscription_id: subscriptionId,
    p_canceled: canceled.ok, p_note: canceled.ok ? "Verified superseded cancellation" : canceled.error,
  });
  if (markErr || !Array.isArray(marked) || marked.length !== 1) return unavailable();
  if (!canceled.ok) return canceled;
  if (marked[0].superseded_cancel_status !== "CANCELED") return mismatch();
  return { ok: true };
}
