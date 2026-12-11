// Shared Supabase Edge Function Admin Client & ECC P-256 / Legacy User JWT Verifier.
// Eliminates direct `SUPABASE_SERVICE_ROLE_KEY` / `SUPABASE_ANON_KEY` legacy coupling across
// all five Digital Black Box Edge Functions while maintaining 100% production compatibility.

import { createClient, type SupabaseClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  applySupabaseAdminHeaders,
  buildUserAuthVerificationHeaders,
  extractUserBearerJwt,
  normalizeEnvSecret,
  resolveSupabaseAuthApiKey,
  resolveSupabaseSecretKey,
  type EnvReader,
} from "./supabase_keys.ts";

export {
  applySupabaseAdminHeaders,
  buildUserAuthVerificationHeaders,
  extractUserBearerJwt,
  isJwtFormat,
  isOpaquePublishableKey,
  isOpaqueSecretKey,
  isOpaqueSupabaseKey,
  normalizeEnvSecret,
  parseNamedSupabaseKeysMap,
  resolveSupabaseAuthApiKey,
  resolveSupabaseSecretKey,
} from "./supabase_keys.ts";

export function resolveSupabaseUrl(env: EnvReader = Deno.env): string {
  return normalizeEnvSecret(env.get("SUPABASE_URL")).replace(/\/+$/, "");
}

/**
 * Creates a server-side admin Supabase client using the resolved secret key:
 *   * Staging / modern projects: reads `phase6b_staging` (or active `sb_secret_*`) from
 *     `SUPABASE_SECRET_KEYS`, sending ONLY `apikey: sb_secret_...` (never as Bearer!).
 *   * Existing production: falls back to `SUPABASE_SERVICE_ROLE_KEY` cleanly.
 */
export function createSupabaseAdminClient(
  supabaseUrl: string,
  secretKey: string,
): SupabaseClient {
  const customFetch: typeof fetch = (input, init) => {
    const baseHeaders = new Headers(
      init?.headers ?? (input instanceof Request ? input.headers : undefined),
    );
    applySupabaseAdminHeaders(baseHeaders, secretKey);
    return fetch(input, { ...init, headers: baseHeaders });
  };

  return createClient(supabaseUrl, secretKey, {
    auth: { persistSession: false, autoRefreshToken: false },
    global: { fetch: customFetch },
  });
}

export function initAdminContext(
  env: EnvReader = Deno.env,
): { ok: true; supabaseUrl: string; admin: SupabaseClient; keySource: string } | { ok: false; error: string } {
  const supabaseUrl = resolveSupabaseUrl(env);
  const resolvedSecret = resolveSupabaseSecretKey(env);
  if (!supabaseUrl || !resolvedSecret) {
    return { ok: false, error: "Server configuration incomplete." };
  }
  return {
    ok: true,
    supabaseUrl,
    admin: createSupabaseAdminClient(supabaseUrl, resolvedSecret.key),
    keySource: resolvedSecret.source,
  };
}

/**
 * Verifies an authenticated customer's session JWT (supports BOTH ECC P-256 / ES256 and
 * legacy HS256 tokens; rejects revoked signing keys, expired/revoked sessions, and opaque
 * API keys passed as Bearer tokens) directly against Supabase Auth `GET /auth/v1/user`.
 */
export async function verifyAuthenticatedUserJwt(
  supabaseUrl: string,
  req: Request,
  env: EnvReader = Deno.env,
): Promise<
  | { ok: true; userId: string; email: string }
  | { ok: false; status: number; error: string }
> {
  const extracted = extractUserBearerJwt(req.headers.get("Authorization"));
  if (!extracted.ok) {
    return extracted;
  }

  const authApiKey = resolveSupabaseAuthApiKey(env);
  if (!authApiKey) {
    return { ok: false, status: 500, error: "Server configuration incomplete." };
  }

  let resp: Response;
  try {
    resp = await fetch(`${supabaseUrl}/auth/v1/user`, {
      method: "GET",
      headers: buildUserAuthVerificationHeaders(authApiKey.key, extracted.jwt),
    });
  } catch {
    return { ok: false, status: 503, error: "Authentication service temporarily unavailable." };
  }

  if (!resp.ok) {
    return { ok: false, status: 401, error: "Invalid or expired user session." };
  }

  let parsed: Record<string, unknown> = {};
  try {
    const raw = await resp.json();
    if (raw && typeof raw === "object" && !Array.isArray(raw)) {
      parsed = raw as Record<string, unknown>;
    }
  } catch {
    return { ok: false, status: 401, error: "Invalid or expired user session." };
  }

  const userId = String(parsed.id || "").trim();
  const email = String(parsed.email || "").trim();
  if (!userId) {
    return { ok: false, status: 401, error: "Invalid or expired user session." };
  }

  return { ok: true, userId, email };
}
