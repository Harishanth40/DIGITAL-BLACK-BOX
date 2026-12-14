import { verifyCapturedSubscriptionChargeWithRazorpay } from "../supabase/functions/_shared/razorpay.ts";

const owner = "11111111-1111-4111-8111-111111111111";
const params = { paymentId: "pay_abcdef1234", subscriptionId: "sub_abcdef1234", invoiceIdHint: "inv_abcdef1234", expectedPlanId: "plan_abcdef1234", expectedAmountMinor: 29900, expectedOwnerId: owner, expectedPlanCode: "PRO", expectedMode: "test" as const };
const payment = { id: params.paymentId, status: "captured", amount: 29900, currency: "INR", invoice_id: params.invoiceIdHint, amount_refunded: 0 };
const subscription = { id: params.subscriptionId, status: "active", plan_id: params.expectedPlanId, notes: { owner_id: owner, plan_code: "PRO" } };
const invoice = { id: params.invoiceIdHint, status: "paid", amount: 29900, amount_paid: 29900, currency: "INR", subscription_id: params.subscriptionId, payment_id: params.paymentId };

for (const c of [
  { name: "authenticated subscription retries", s: { status: "authenticated" }, code: "SUBSCRIPTION_NOT_ACTIVE", retry: true },
  { name: "created subscription retries", s: { status: "created" }, code: "SUBSCRIPTION_NOT_ACTIVE", retry: true },
  { name: "canceled subscription fails closed", s: { status: "cancelled" }, code: "SUBSCRIPTION_NOT_ACTIVE", retry: false },
  { name: "authorized payment retries", p: { status: "authorized" }, code: "PAYMENT_NOT_CAPTURED", retry: true },
  { name: "matching unpaid invoice retries", i: { status: "issued", amount_paid: 0 }, code: "INVOICE_PAYMENT_PENDING", retry: true },
  { name: "wrong invoice identity never retries as pending", i: { status: "issued", subscription_id: "sub_other1234" }, code: "INVOICE_NOT_PAID_OR_MISMATCHED", retry: false },
  { name: "wrong owner rejected", s: { notes: { owner_id: "other", plan_code: "PRO" } }, code: "SUBSCRIPTION_OWNERSHIP_MISMATCH", retry: false },
  { name: "wrong price rejected", p: { amount: 1 }, code: "EXACT_AMOUNT_MISMATCH", retry: false },
  { name: "refunded charge rejected", p: { amount_refunded: 29900 }, code: "PAYMENT_ALREADY_REFUNDED", retry: false },
  { name: "all verified active paid capture passes", code: "OK", retry: false },
]) {
  Deno.test(c.name, async () => {
    const original = globalThis.fetch;
    globalThis.fetch = async (input) => {
      const url = String(input);
      const data = url.includes("/payments/") ? { ...payment, ...c.p } : url.includes("/subscriptions/") ? { ...subscription, ...c.s } : { ...invoice, ...c.i };
      return new Response(JSON.stringify(data), { status: 200 });
    };
    try {
      const result = await verifyCapturedSubscriptionChargeWithRazorpay("rzp_test_abcdefgh1234", "dummy_test_secret", params);
      if (c.code === "OK") { if (!result.ok) throw new Error(`Expected verified charge: ${result.errorCode}`); }
      else if (result.ok || result.errorCode !== c.code || result.retryable !== c.retry) throw new Error(`Unexpected result: ${JSON.stringify(result)}`);
    } finally { globalThis.fetch = original; }
  });
}
