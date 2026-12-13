// Phase 6D browser callback regression using a mocked DOM and Razorpay SDK.
// No network access, no actual payment, no database mutation.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const original = fs.readFileSync("static/js/cloud_billing.js", "utf8");
const marker = '    document.addEventListener("DOMContentLoaded", initBillingPage);';
assert.equal(original.split(marker).length, 2);
const instrumented = original.replace(marker, `
    globalThis.testHooks = {
        start: startRazorpayCheckout,
        setMode: (mode) => { currentPaymentMode = mode; },
        inFlight: () => checkoutInFlight,
    };
    showPaymentResult = (...args) => globalThis.testResults.push(args);
    loadBilling = async () => {};
`);
const checkout = {
    key_id: "rzp_test_LocalExample123",
    subscription_id: "sub_LocalExample123",
    billing_mode: "test",
    is_test_mode: true,
};
const callback = {
    razorpay_payment_id: "pay_LocalExample123",
    razorpay_subscription_id: checkout.subscription_id,
    razorpay_signature: "mock-signature",
};
const verified = {
    verified: true, payment_status: "CAPTURED", plan_code: "PRO",
    subscription_status: "ACTIVE", already_processed: false,
    provider_payment_id: callback.razorpay_payment_id,
    provider_subscription_id: checkout.subscription_id,
    billing_mode: "test", is_test_mode: true,
};
const failed = {error: {code: "MOCK_DECLINED", metadata: {payment_id: "pay_LocalExample123"}}};
function harness({mode = "test", create = checkout, verify = verified, report = {
    recorded: false, verification_pending: true,
}} = {}) {
    const calls = [], results = [];
    let sdk;
    const context = {
        testResults: results,
        document: {},
        window: { Razorpay: class {
            constructor(options) { this.options = options; sdk = this; }
            on(event, handler) { assert.equal(event, "payment.failed"); this.failure = handler; }
            open() {}
        }},
        CloudCore: { async apiFetch(path) {
            calls.push(path);
            if (path.endsWith("/create")) return create;
            if (path.endsWith("/verify")) return await verify;
            if (path.endsWith("/failure")) return await report;
            throw Error("Unexpected API route: " + path);
        }},
    };
    vm.runInNewContext(instrumented, context);
    const hooks = context.testHooks;
    hooks.setMode(mode);
    return {hooks, calls, results, get sdk() {return sdk;}, last: () => results.at(-1)};
}
function deferred() {
    let resolve, reject;
    const promise = new Promise((a,b) => {resolve=a; reject=b;});
    return {promise, resolve, reject};
}
async function start(opts) {
    const h = harness(opts);
    await h.hooks.start("PRO");
    return h;
}
let count = 0;
async function check(name, fn) {
    await fn();
    console.log("PASS:", name);
    count++;
}
await check("Disabled mode does not create checkout", async () => {
    const h = await start({mode:"disabled"});
    assert.equal(h.calls.length, 0);
    assert.equal(h.hooks.inFlight(), false);
});
await check("Cross-mode checkout response cannot open SDK", async () => {
    const h = await start({create:{...checkout, billing_mode:"live"}});
    assert.equal(h.sdk, undefined);
    assert.equal(h.last()[0], "error");
});
await check("Authoritatively verified new capture shows activation", async () => {
    const h = await start();
    await h.sdk.options.handler(callback);
    assert.equal(h.last()[0], "success");
    assert.match(h.last()[1], /PLAN ACTIVATED/);
    assert.equal(h.hooks.inFlight(), false);
});
for (const [name, data] of [
    ["Unverified response", {...verified, verified:false}],
    ["Refunded payment", {...verified, payment_status:"REFUNDED"}],
    ["Historical replay", {...verified, already_processed:true}],
    ["Inactive subscription", {...verified, subscription_status:"CANCELED"}],
    ["Wrong payment identity", {...verified, provider_payment_id:"pay_OtherMock123"}],
    ["Wrong subscription identity", {...verified, provider_subscription_id:"sub_OtherMock123"}],
]) {
    await check(`${name} cannot show new activation`, async () => {
        const h = await start({verify:data});
        await h.sdk.options.handler(callback);
        assert.equal(h.last()[0], "pending");
        assert.ok(!h.results.some(x=>x[0]==="success"));
    });
}
await check("Advisory failure remains pending and checkout locked", async () => {
    const h = await start();
    await h.sdk.failure(failed);
    assert.equal(h.last()[1], "PAYMENT STATUS PENDING");
    assert.equal(h.hooks.inFlight(), true);
    await h.hooks.start("PRO");
    await h.sdk.failure(failed);
    assert.equal(h.calls.filter(x=>x.endsWith("/create")).length, 1);
    assert.equal(h.calls.filter(x=>x.endsWith("/failure")).length, 1);
    h.sdk.options.modal.ondismiss();
    assert.equal(h.hooks.inFlight(), false);
});
await check("Late failure cannot overwrite verified success", async () => {
    const h = await start();
    await h.sdk.options.handler(callback);
    await h.sdk.failure(failed);
    assert.equal(h.last()[0], "success");
    assert.equal(h.calls.filter(x=>x.endsWith("/failure")).length, 0);
});
await check("Dismissal cannot unlock checkout during verification", async () => {
    const v = deferred();
    const h = await start({verify:v.promise});
    const p = h.sdk.options.handler(callback);
    h.sdk.options.modal.ondismiss();
    assert.equal(h.hooks.inFlight(), true);
    v.resolve(verified);
    await p;
    assert.equal(h.last()[0], "success");
    assert.equal(h.hooks.inFlight(), false);
});
await check("In-flight failure report cannot overwrite later verified success", async () => {
    const r = deferred();
    const h = await start({report:r.promise});
    const p = h.sdk.failure(failed);
    await h.sdk.options.handler(callback);
    r.resolve({recorded:false,verification_pending:true});
    await p;
    assert.equal(h.last()[0], "success");
});
await check("Verification request outage is not definite failure or activation", async () => {
    const v = deferred();
    const h = await start({verify:v.promise});
    const p = h.sdk.options.handler(callback);
    v.reject(Error("mock outage"));
    await p;
    assert.equal(h.last()[0], "pending");
    assert.equal(h.hooks.inFlight(), false);
});
console.log(`STEP 97 FRONTEND MOCK TESTS PASS: ${count}/${count}`);
