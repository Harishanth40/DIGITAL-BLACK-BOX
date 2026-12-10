// Shared security, hashing, and payload validation helpers for Digital Black Box Edge Functions.

export const MAX_PAYLOAD_BYTES = 262_144; // 256 KiB per request
export const MAX_BATCH_ITEMS = 50;
export const MAX_FUTURE_SKEW_SECONDS = 300; // 5 minutes
export const MAX_PAST_AGE_SECONDS = 30 * 24 * 3600; // 30 days

export const SENSITIVE_KEY_TOKENS = [
  "password",
  "passwd",
  "secret",
  "token",
  "credential",
  "apikey",
  "api_key",
  "authorization",
  "cookie",
  "cmdline",
  "environ",
  "username",
  "keystroke",
  "private_key",
  "access_key",
  "session_id",
];

export const ALLOWED_VERIFICATION_STATUSES = new Set([
  "CONFIRMED",
  "OBSERVED",
  "SUSPECTED",
]);

export const ALLOWED_SEVERITIES = new Set(["INFO", "WARN", "CRITICAL"]);

const PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // Ambiguity-free Crockford-like alphabet

export function jsonResponse(
  body: Record<string, unknown>,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function generatePairingCode(): { raw: string; normalized: string; prefix: string } {
  const randomBytes = new Uint8Array(12);
  crypto.getRandomValues(randomBytes);
  let chars = "";
  for (let i = 0; i < randomBytes.length; i++) {
    chars += PAIRING_ALPHABET[randomBytes[i] % PAIRING_ALPHABET.length];
  }
  const formatted = `${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`;
  return {
    raw: formatted,
    normalized: chars,
    prefix: chars.slice(0, 4),
  };
}

export function normalizePairingCode(code: string): string {
  return String(code || "")
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");
}

export function generateDeviceSecret(): { secret: string; keyPrefix: string } {
  const randomBytes = new Uint8Array(32); // 256 bits of cryptographic entropy
  crypto.getRandomValues(randomBytes);
  const hex = Array.from(randomBytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const keyPrefix = `dbb_live_${hex.slice(0, 8)}`;
  const secret = `${keyPrefix}_${hex.slice(8)}`;
  return { secret, keyPrefix };
}

export function findSensitiveField(obj: unknown, path = ""): string | null {
  if (obj === null || obj === undefined || typeof obj !== "object") {
    return null;
  }
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i++) {
      const hit = findSensitiveField(obj[i], `${path}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  for (const [key, value] of Object.entries(obj as Record<string, unknown>)) {
    const keyLower = key.toLowerCase();
    for (const token of SENSITIVE_KEY_TOKENS) {
      if (keyLower.includes(token)) {
        return path ? `${path}.${key}` : key;
      }
    }
    const nested = findSensitiveField(value, path ? `${path}.${key}` : key);
    if (nested) return nested;
  }
  return null;
}

export function isSimulatedPayload(item: Record<string, unknown>): boolean {
  const data = (item.data && typeof item.data === "object"
    ? (item.data as Record<string, unknown>)
    : item) as Record<string, unknown>;

  if (item.is_simulated === true || data.is_simulated === true) return true;
  if (String(item.origin || data.origin || "").toUpperCase() === "SIMULATED") return true;
  if (
    String(item.verification_status || data.verification_status || "").toUpperCase() ===
    "SIMULATED"
  ) {
    return true;
  }
  const incId = String(data.id || data.local_incident_id || "").toUpperCase();
  if (incId.startsWith("SIM")) return true;

  const title = String(data.title || "").toUpperCase();
  if (title.includes("SIMULATED")) return true;

  const source = String(data.source || "").toUpperCase();
  if (source === "SIMULATION") return true;

  const message = String(data.message || "").toUpperCase();
  if (message.includes("[SIMULATION]")) return true;

  return false;
}

export function parseUtcEpochSeconds(raw: unknown): number | null {
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return raw;
  }
  if (typeof raw === "string" && raw.trim() !== "") {
    const asNum = Number(raw);
    if (Number.isFinite(asNum)) return asNum;
    const parsedMs = Date.parse(raw);
    if (Number.isFinite(parsedMs)) return parsedMs / 1000;
  }
  return null;
}

export function isValidTimestamp(epochSec: number | null, nowSec: number): boolean {
  if (epochSec === null || !Number.isFinite(epochSec)) return false;
  if (epochSec > nowSec + MAX_FUTURE_SKEW_SECONDS) return false;
  if (epochSec < nowSec - MAX_PAST_AGE_SECONDS) return false;
  return true;
}

export function isPercent(val: unknown): val is number {
  return typeof val === "number" && Number.isFinite(val) && val >= 0 && val <= 100;
}

export async function readBoundedJson(
  req: Request,
  maxBytes = MAX_PAYLOAD_BYTES,
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; status: number; error: string }> {
  const contentLength = req.headers.get("content-length");
  if (contentLength && Number(contentLength) > maxBytes) {
    return { ok: false, status: 413, error: "Payload exceeds maximum allowed size." };
  }
  const rawText = await req.text();
  const byteLength = new TextEncoder().encode(rawText).byteLength;
  if (byteLength > maxBytes) {
    return { ok: false, status: 413, error: "Payload exceeds maximum allowed size." };
  }
  try {
    const parsed = JSON.parse(rawText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, status: 400, error: "JSON object payload required." };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch {
    return { ok: false, status: 400, error: "Invalid JSON payload." };
  }
}
