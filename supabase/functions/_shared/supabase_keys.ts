// Pure TypeScript Supabase API Key & Header Resolution Helpers (Deno & Node 24 compatible).
// Supports BOTH:
//   * Modern Supabase opaque API keys (`sb_publishable_*`, `sb_secret_*`) including
//     named secret keys inside `SUPABASE_SECRET_KEYS` (e.g., `phase6b_staging`) and
//     ECC P-256 (ES256) user session JWTs.
//   * Backward-compatible legacy JWT API keys (`SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_ANON_KEY`)
//     for existing production deployments where legacy keys remain active.
//
// Security guarantees:
//   * NEVER logs, echoes, or returns secret key material in diagnostics.
//   * Strictly sends opaque `sb_secret_*` / `sb_publishable_*` keys in `apikey` header ONLY
//     (NEVER as `Authorization: Bearer`).
//   * Strictly reserves `Authorization: Bearer <jwt>` for authenticated user session JWTs
//     (or legacy JWT fallback on existing production).

export interface EnvReader {
  get(name: string): string | undefined;
}

export interface ResolvedSupabaseKey {
  key: string;
  source: string;
  isOpaque: boolean;
}

const INVISIBLE_EDGE_CHARS_RE = /^[\s\uFEFF\u200B-\u200D\u2060\u00A0]+|[\s\uFEFF\u200B-\u200D\u2060\u00A0]+$/g;
const JWT_SHAPE_RE = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/;

/**
 * Trims surrounding whitespace, invisible Unicode BOM/zero-width chars,
 * and at most ONE matching pair of wrapping quotes ("..." or '...').
 */
export function normalizeEnvSecret(raw: string | undefined): string {
  let clean = String(raw ?? "").replace(INVISIBLE_EDGE_CHARS_RE, "");
  if (
    clean.length >= 2 &&
    ((clean.startsWith('"') && clean.endsWith('"')) ||
      (clean.startsWith("'") && clean.endsWith("'")))
  ) {
    clean = clean.slice(1, -1).replace(INVISIBLE_EDGE_CHARS_RE, "");
  }
  return clean;
}

export function isOpaqueSecretKey(key: string): boolean {
  return normalizeEnvSecret(key).startsWith("sb_secret_");
}

export function isOpaquePublishableKey(key: string): boolean {
  return normalizeEnvSecret(key).startsWith("sb_publishable_");
}

export function isOpaqueSupabaseKey(key: string): boolean {
  const clean = normalizeEnvSecret(key);
  return clean.startsWith("sb_secret_") || clean.startsWith("sb_publishable_");
}

export function isJwtFormat(token: string): boolean {
  return JWT_SHAPE_RE.test(normalizeEnvSecret(token));
}

/**
 * Safely parses `SUPABASE_SECRET_KEYS` / `SUPABASE_PUBLISHABLE_KEYS`.
 * Supabase injects these as JSON objects mapping key names to opaque keys, e.g.:
 *   {"phase6b_staging": "sb_secret_...", "default": "sb_secret_..."}
 */
export function parseNamedSupabaseKeysMap(raw: string | undefined): Record<string, string> {
  const clean = normalizeEnvSecret(raw);
  if (!clean) {
    return {};
  }
  if (clean.startsWith("sb_secret_") || clean.startsWith("sb_publishable_")) {
    return { default: clean };
  }
  try {
    const parsed = JSON.parse(clean);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const out: Record<string, string> = {};
    for (const [name, val] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof val === "string") {
        const normVal = normalizeEnvSecret(val);
        const normName = String(name || "").trim();
        if (normName && normVal) {
          out[normName] = normVal;
        }
      }
    }
    return out;
  } catch {
    return {};
  }
}

function lookupNamedKey(
  map: Record<string, string>,
  preferredNames: string[],
  requiredPrefix: string,
): { name: string; value: string } | null {
  const lowerIndex = new Map<string, { name: string; value: string }>();
  for (const [name, value] of Object.entries(map)) {
    if (value.startsWith(requiredPrefix)) {
      lowerIndex.set(name.toLowerCase(), { name, value });
    }
  }
  for (const candidate of preferredNames) {
    const cleanName = candidate.trim();
    if (!cleanName) continue;
    const direct = map[cleanName];
    if (direct && direct.startsWith(requiredPrefix)) {
      return { name: cleanName, value: direct };
    }
    const ci = lowerIndex.get(cleanName.toLowerCase());
    if (ci) {
      return ci;
    }
  }
  // Fallback to deterministic sorted first matching opaque key so rotated keys always resolve
  const sortedNames = Object.keys(map).sort();
  for (const name of sortedNames) {
    const value = map[name];
    if (value.startsWith(requiredPrefix)) {
      return { name, value };
    }
  }
  return null;
}

/**
 * Resolves the privileged backend Supabase API key for Edge Functions.
 * Priority:
 *   1. Named `sb_secret_*` from `SUPABASE_SECRET_KEYS` (explicit `DBB_SUPABASE_SECRET_KEY_NAME`
 *      or `SUPABASE_SECRET_KEY_NAME` -> `"phase6b_staging"` -> `"default"` -> first `sb_secret_*`).
 *   2. Flat `SUPABASE_SECRET_KEY` (`sb_secret_*`).
 *   3. `SUPABASE_SERVICE_ROLE_KEY` if opaque (`sb_secret_*`).
 *   4. Legacy production fallback: JWT `SUPABASE_SERVICE_ROLE_KEY` ONLY when no `sb_secret_*` exists.
 */
export function resolveSupabaseSecretKey(env: EnvReader): ResolvedSupabaseKey | null {
  const preferredName =
    normalizeEnvSecret(env.get("DBB_SUPABASE_SECRET_KEY_NAME")) ||
    normalizeEnvSecret(env.get("SUPABASE_SECRET_KEY_NAME"));

  const secretMap = parseNamedSupabaseKeysMap(env.get("SUPABASE_SECRET_KEYS"));
  const namedMatch = lookupNamedKey(
    secretMap,
    [preferredName, "phase6b_staging", "default"],
    "sb_secret_",
  );
  if (namedMatch) {
    return {
      key: namedMatch.value,
      source: `SUPABASE_SECRET_KEYS:${namedMatch.name}`,
      isOpaque: true,
    };
  }

  const flatSecret = normalizeEnvSecret(env.get("SUPABASE_SECRET_KEY"));
  if (flatSecret.startsWith("sb_secret_")) {
    return {
      key: flatSecret,
      source: "SUPABASE_SECRET_KEY",
      isOpaque: true,
    };
  }

  const serviceRole = normalizeEnvSecret(env.get("SUPABASE_SERVICE_ROLE_KEY"));
  if (serviceRole.startsWith("sb_secret_")) {
    return {
      key: serviceRole,
      source: "SUPABASE_SERVICE_ROLE_KEY",
      isOpaque: true,
    };
  }

  // Backward-compatible fallback for existing production projects still using legacy JWT service_role key
  if (serviceRole) {
    return {
      key: serviceRole,
      source: "SUPABASE_SERVICE_ROLE_KEY_LEGACY",
      isOpaque: false,
    };
  }

  return null;
}

/**
 * Resolves the API key used for server-side user JWT verification against `/auth/v1/user`.
 * Priority:
 *   1. `sb_publishable_*` from `SUPABASE_PUBLISHABLE_KEYS` (`DBB_SUPABASE_PUBLISHABLE_KEY_NAME` -> `"default"` -> first).
 *   2. Flat `SUPABASE_PUBLISHABLE_KEY` (`sb_publishable_*`).
 *   3. `SUPABASE_ANON_KEY` if opaque (`sb_publishable_*`).
 *   4. Active opaque `sb_secret_*` (when legacy API keys are disabled and only `SUPABASE_SECRET_KEYS` is injected).
 *   5. Legacy production fallback: JWT `SUPABASE_ANON_KEY` (only when no opaque keys exist).
 */
export function resolveSupabaseAuthApiKey(env: EnvReader): ResolvedSupabaseKey | null {
  const preferredName =
    normalizeEnvSecret(env.get("DBB_SUPABASE_PUBLISHABLE_KEY_NAME")) ||
    normalizeEnvSecret(env.get("SUPABASE_PUBLISHABLE_KEY_NAME"));

  const pubMap = parseNamedSupabaseKeysMap(env.get("SUPABASE_PUBLISHABLE_KEYS"));
  const namedPub = lookupNamedKey(pubMap, [preferredName, "default"], "sb_publishable_");
  if (namedPub) {
    return {
      key: namedPub.value,
      source: `SUPABASE_PUBLISHABLE_KEYS:${namedPub.name}`,
      isOpaque: true,
    };
  }

  const flatPub = normalizeEnvSecret(env.get("SUPABASE_PUBLISHABLE_KEY"));
  if (flatPub.startsWith("sb_publishable_")) {
    return {
      key: flatPub,
      source: "SUPABASE_PUBLISHABLE_KEY",
      isOpaque: true,
    };
  }

  const anonKey = normalizeEnvSecret(env.get("SUPABASE_ANON_KEY"));
  if (anonKey.startsWith("sb_publishable_")) {
    return {
      key: anonKey,
      source: "SUPABASE_ANON_KEY",
      isOpaque: true,
    };
  }

  // If project has migrated to opaque secret keys (legacy keys disabled), prefer opaque key over disabled legacy anon!
  const secretKey = resolveSupabaseSecretKey(env);
  if (secretKey && secretKey.isOpaque) {
    return {
      key: secretKey.key,
      source: `${secretKey.source}:auth_apikey`,
      isOpaque: true,
    };
  }

  // Legacy production fallback
  if (anonKey) {
    return {
      key: anonKey,
      source: "SUPABASE_ANON_KEY_LEGACY",
      isOpaque: false,
    };
  }

  if (flatPub) {
    return {
      key: flatPub,
      source: "SUPABASE_PUBLISHABLE_KEY_LEGACY",
      isOpaque: false,
    };
  }

  return null;
}

/**
 * Extracts and validates an authenticated user session JWT from `Authorization: Bearer <jwt>`.
 * Strictly rejects missing headers, opaque API keys (`sb_*`) passed as Bearer, and non-JWT strings.
 */
export function extractUserBearerJwt(
  authHeader: string | null | undefined,
): { ok: true; jwt: string } | { ok: false; status: number; error: string } {
  const raw = String(authHeader || "").trim();
  if (!raw || !raw.toLowerCase().startsWith("bearer ")) {
    return { ok: false, status: 401, error: "Missing bearer token." };
  }
  const token = raw.slice("bearer ".length).trim();
  if (!token || isOpaqueSupabaseKey(token) || !isJwtFormat(token)) {
    return { ok: false, status: 401, error: "Invalid or expired user session." };
  }
  return { ok: true, jwt: token };
}

/**
 * Applies strictly compliant Supabase request headers for admin backend calls:
 *   * Always sets `apikey: <key>`.
 *   * If `<key>` is opaque (`sb_secret_*` / `sb_publishable_*`), strips any
 *     `Authorization: Bearer sb_...` header so PostgREST/Gateway never rejects it as an invalid JWT!
 *   * If `<key>` is a legacy JWT (`eyJ...`), preserves `Authorization: Bearer <jwt>` for production compatibility.
 */
export function applySupabaseAdminHeaders(
  headers: Headers,
  adminKey: string,
): Headers {
  const clean = normalizeEnvSecret(adminKey);
  headers.set("apikey", clean);
  if (isOpaqueSupabaseKey(clean)) {
    const authVal = (headers.get("Authorization") || "").trim();
    if (
      authVal === `Bearer ${clean}` ||
      authVal.toLowerCase().startsWith("bearer sb_")
    ) {
      headers.delete("Authorization");
    }
  } else if (!headers.has("Authorization") && clean) {
    headers.set("Authorization", `Bearer ${clean}`);
  }
  return headers;
}

/**
 * Builds headers for authenticating a user JWT against `/auth/v1/user`:
 *   * `apikey` carries the project API key (`sb_publishable_*`, `sb_secret_*`, or legacy `anon`).
 *   * `Authorization: Bearer <user_jwt>` carries strictly the authenticated user's session JWT.
 */
export function buildUserAuthVerificationHeaders(
  apiKey: string,
  userJwt: string,
): Record<string, string> {
  return {
    apikey: normalizeEnvSecret(apiKey),
    Authorization: `Bearer ${userJwt.trim()}`,
    Accept: "application/json",
  };
}
