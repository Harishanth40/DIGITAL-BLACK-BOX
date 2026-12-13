import {
  checkBillingDatabaseMode,
  cancelVerifiedSuperseded,
  providerSubscriptionMatches,
} from "../supabase/functions/_shared/billing_guard.ts";

const OWNER = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";
const SUB = "sub_LocalTest123456";
const KEY = "rzp_test_LocalTest123456";
const SECRET = "mock_secret_not_real";

type Admin = Parameters<typeof cancelVerifiedSuperseded>[0];

function equal(actual: unknown, expected: unknown) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(
      `Expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`
    );
  }
}

type Options = {
  dbMode?: boolean;
  dbError?: boolean;
  missingHistory?: boolean;
  conflict?: boolean;
  activeConflict?: boolean;
  wrongCurrentMode?: boolean;
  wrongSuperseded?: boolean;
  alreadyCanceled?: boolean;
  wrongRemoteOwner?: boolean;
  remoteUnavailable?: boolean;
  cancelUnavailable?: boolean;
  markError?: boolean;
  historyError?: boolean;
};

function mockAdmin(options: Options, calls: string[]): Admin {
  return {
    async rpc(name: string, args: Record<string, unknown>) {
      calls.push(name);

      if (name === "assert_billing_runtime_mode") {
        equal(args.p_expected_mode, "test");

        return {
          data: [{ is_test_mode: options.dbMode ?? true }],
          error: options.dbError ? { message: "mock error" } : null,
        };
      }

      if (name === "mark_superseded_subscription_canceled") {
        return {
          data: [{
            superseded_cancel_status:
              args.p_canceled ? "CANCELED" : "RETRY_PENDING",
          }],
          error: options.markError ? { message: "mock error" } : null,
        };
      }

      throw new Error(`Unexpected RPC: ${name}`);
    },

    from(table: string) {
      let conflictQuery = false;

      const builder = {
        select(_fields: string) {
          return builder;
        },

        eq(_field: string, _value: unknown) {
          return builder;
        },

        or(_filter: string) {
          conflictQuery = true;
          return builder;
        },

        async maybeSingle() {
          calls.push("subscription_lookup");

          return {
            data: {
              billing_provider: "RAZORPAY",
              external_subscription_id: "sub_NewActive123",
              is_test_subscription: !options.wrongCurrentMode,
              superseded_subscription_id:
                options.wrongSuperseded ? "sub_Other123456" : SUB,
              superseded_cancel_status:
                options.alreadyCanceled ? "CANCELED" : "PENDING",
            },
            error: null,
          };
        },

        async limit(_count: number) {
          if (table === "user_subscriptions") {
            calls.push("active_lookup");

            return {
              data: options.activeConflict ? [{ owner_id: OTHER }] : [],
              error: null,
            };
          }

          if (conflictQuery) {
            calls.push("conflict_lookup");

            return {
              data: options.conflict ? [{ id: "conflict" }] : [],
              error: null,
            };
          }

          calls.push("history_lookup");

          return {
            data: options.missingHistory ? [] : [{ id: "history" }],
            error: options.historyError ? { message: "mock error" } : null,
          };
        },
      };

      return builder;
    },
  } as unknown as Admin;
}

const cases: {
  name: string;
  options: Options;
  ok: boolean;
  gets: number;
  posts: number;
  marks: number;
}[] = [
  {
    name: "valid cancellation",
    options: {},
    ok: true, gets: 1, posts: 1, marks: 1,
  },
  {
    name: "database mode mismatch blocked",
    options: { dbMode: false },
    ok: false, gets: 0, posts: 0, marks: 0,
  },
  {
    name: "database error fails closed",
    options: { dbError: true },
    ok: false, gets: 0, posts: 0, marks: 0,
  },
  {
    name: "missing historical payment blocked",
    options: { missingHistory: true },
    ok: false, gets: 0, posts: 0, marks: 0,
  },
  {
    name: "conflicting payment identity blocked",
    options: { conflict: true },
    ok: false, gets: 0, posts: 0, marks: 0,
  },
  {
    name: "active subscription cancellation blocked",
    options: { activeConflict: true },
    ok: false, gets: 0, posts: 0, marks: 0,
  },
  {
    name: "cross-mode current subscription blocked",
    options: { wrongCurrentMode: true },
    ok: false, gets: 0, posts: 0, marks: 0,
  },
  {
    name: "incorrect superseded subscription blocked",
    options: { wrongSuperseded: true },
    ok: false, gets: 0, posts: 0, marks: 0,
  },
  {
    name: "already canceled is idempotent",
    options: { alreadyCanceled: true },
    ok: true, gets: 0, posts: 0, marks: 0,
  },
  {
    name: "provider owner mismatch blocks POST",
    options: { wrongRemoteOwner: true },
    ok: false, gets: 1, posts: 0, marks: 0,
  },
  {
    name: "provider lookup outage blocks POST",
    options: { remoteUnavailable: true },
    ok: false, gets: 1, posts: 0, marks: 0,
  },
  {
    name: "cancellation outage returns failure",
    options: { cancelUnavailable: true },
    ok: false, gets: 1, posts: 1, marks: 1,
  },
  {
    name: "database persistence failure not reported as success",
    options: { markError: true },
    ok: false, gets: 1, posts: 1, marks: 1,
  },
  {
    name: "historical payment lookup error fails closed",
    options: { historyError: true },
    ok: false, gets: 0, posts: 0, marks: 0,
  },
];

for (const test of cases) {
  Deno.test(`Phase 6D guard: ${test.name}`, async () => {
    const calls: string[] = [];
    const originalFetch = globalThis.fetch;

    globalThis.fetch = (async (
      _input: RequestInfo | URL,
      init?: RequestInit,
    ) => {
      const method = init?.method || "GET";
      calls.push(method);

      if (method === "GET") {
        return new Response(JSON.stringify({
          id: SUB,
          notes: {
            owner_id: test.options.wrongRemoteOwner ? OTHER : OWNER,
          },
          status: "active",
        }), {
          status: test.options.remoteUnavailable ? 503 : 200,
        });
      }

      return new Response(JSON.stringify({
        id: SUB,
        status: "cancelled",
      }), {
        status: test.options.cancelUnavailable ? 503 : 200,
      });
    }) as typeof fetch;

    try {
      const result = await cancelVerifiedSuperseded(
        mockAdmin(test.options, calls),
        KEY,
        SECRET,
        OWNER,
        SUB,
        "test",
      );

      equal(result.ok, test.ok);
      equal(calls.filter(x => x === "GET").length, test.gets);
      equal(calls.filter(x => x === "POST").length, test.posts);
      equal(
        calls.filter(x =>
          x === "mark_superseded_subscription_canceled"
        ).length,
        test.marks,
      );

      if (test.posts) {
        equal(
          calls.indexOf("GET") < calls.indexOf("POST"),
          true,
        );

        equal(
          calls.indexOf("history_lookup") < calls.indexOf("POST"),
          true,
        );
      }
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
}

Deno.test("Phase 6D guard: provider identity verification", () => {
  equal(providerSubscriptionMatches({
    id: SUB, notes: { owner_id: OWNER },
  }, SUB, OWNER), true);

  equal(providerSubscriptionMatches({
    id: SUB, notes: { owner_id: OTHER },
  }, SUB, OWNER), false);

  equal(providerSubscriptionMatches({
    id: SUB,
  }, SUB, OWNER), false);
});

Deno.test("Phase 6D guard: database runtime validation", async () => {
  const result = await checkBillingDatabaseMode(
    mockAdmin({}, []),
    "test",
    "NEW_CHECKOUT",
  );

  equal(result.ok, true);
});
