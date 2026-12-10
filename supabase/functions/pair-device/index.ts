// Digital Black Box — Atomic, Rate-Limited Device Pairing Edge Function
// Exchanges a short-lived, single-use pairing code for a unique revocable device credential
// inside a single Postgres transaction (`atomic_pair_device`).
// Ownership is derived EXCLUSIVELY from the claimed pairing_codes row.
// Revoked devices are strictly rejected and cannot be reactivated.

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  findSensitiveField,
  generateDeviceSecret,
  jsonResponse,
  normalizePairingCode,
  readBoundedJson,
  sha256Hex,
} from "../_shared/security.ts";

const PAIRING_RATE_LIMIT_PER_MINUTE = 10;

function extractClientKey(req: Request): string {
  const cfIp = req.headers.get("cf-connecting-ip");
  if (cfIp && cfIp.trim()) return cfIp.trim();
  const xff = req.headers.get("x-forwarded-for");
  if (xff && xff.trim()) return xff.split(",")[0].trim();
  return "unknown-client";
}

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") {
    return jsonResponse({ error: "Method not allowed." }, 405);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!supabaseUrl || !serviceRoleKey) {
    return jsonResponse({ error: "Server configuration incomplete." }, 500);
  }

  const admin = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  // 1. Enforce per-client pairing attempt rate limit (hashed IP — never store raw IP PII)
  const clientKeyHash = await sha256Hex(`pair:${extractClientKey(req)}`);
  const { data: withinLimit, error: rlErr } = await admin.rpc(
    "check_and_increment_pairing_rate_limit",
    {
      p_client_key_hash: clientKeyHash,
      p_max_attempts: PAIRING_RATE_LIMIT_PER_MINUTE,
    },
  );
  if (rlErr) {
    return jsonResponse({ error: "Pairing rate-limit check failed." }, 500);
  }
  if (withinLimit === false) {
    return jsonResponse(
      { error: "Too many pairing attempts. Wait 60 seconds and try again." },
      429,
      { "Retry-After": "60" },
    );
  }

  // 2. Bounded JSON parsing & sensitive-field validation
  const parsed = await readBoundedJson(req, 16_384);
  if (!parsed.ok) {
    return jsonResponse({ error: parsed.error }, parsed.status);
  }
  const body = parsed.data;

  const sanitizedCheck = { ...body };
  delete sanitizedCheck.pairing_code;
  const sensitiveHit = findSensitiveField(sanitizedCheck);
  if (sensitiveHit) {
    return jsonResponse(
      { error: `Sensitive field rejected: ${sensitiveHit}` },
      422,
    );
  }

  const normalizedCode = normalizePairingCode(String(body.pairing_code || ""));
  if (normalizedCode.length < 8 || normalizedCode.length > 32) {
    return jsonResponse({ error: "Invalid pairing code format." }, 400);
  }

  const agentDeviceId = String(body.agent_device_id || "").trim();
  if (agentDeviceId.length < 6 || agentDeviceId.length > 128) {
    return jsonResponse({ error: "Valid agent_device_id is required." }, 400);
  }

  const hostnameHash = String(body.hostname_hash || "").trim().slice(0, 64);
  const osFamily = String(body.os_family || "unknown").trim().slice(0, 64);
  const osRelease = String(body.os_release || "unknown").trim().slice(0, 64);
  const architecture = String(body.architecture || "unknown").trim().slice(0, 64);
  const cpuCount = Math.max(1, Math.min(1024, Number(body.cpu_count || 1)));
  const label = String(body.label || "").trim().slice(0, 120);

  // 3. Generate cryptographic device credential and pair atomically in one Postgres transaction
  const codeHash = await sha256Hex(normalizedCode);
  const generated = generateDeviceSecret();
  const secretHash = await sha256Hex(generated.secret);

  const { data: pairedRows, error: pairErr } = await admin.rpc("atomic_pair_device", {
    p_code_hash: codeHash,
    p_agent_device_id: agentDeviceId,
    p_hostname_hash: hostnameHash,
    p_os_family: osFamily,
    p_os_release: osRelease,
    p_architecture: architecture,
    p_cpu_count: cpuCount,
    p_label: label,
    p_key_prefix: generated.keyPrefix,
    p_secret_hash: secretHash,
  });

  if (pairErr || !Array.isArray(pairedRows) || pairedRows.length === 0) {
    const errMsg = pairErr?.message || "";
    if (errMsg.includes("INVALID_OR_EXPIRED_PAIRING_CODE")) {
      return jsonResponse(
        { error: "Pairing code is invalid, already used, or expired." },
        401,
      );
    }
    if (errMsg.includes("REVOKED_DEVICE_CANNOT_BE_REACTIVATED")) {
      return jsonResponse(
        { error: "Revoked devices cannot be reactivated. Generate a fresh device identity to re-enroll." },
        403,
      );
    }
    if (errMsg.includes("DEVICE_QUOTA_EXCEEDED")) {
      return jsonResponse(
        {
          error: "Active device limit reached for your subscription plan. Revoke an unused device or upgrade your plan.",
          error_code: "DEVICE_QUOTA_EXCEEDED",
        },
        403,
      );
    }
    if (errMsg.includes("TARGET_DEVICE_NOT_FOUND")) {
      return jsonResponse({ error: "Target device not found." }, 404);
    }
    return jsonResponse({ error: "Device pairing failed." }, 500);
  }

  const paired = pairedRows[0] as {
    device_uuid: string;
    owner_id: string;
    credential_id: string;
    paired_at: string;
  };

  return jsonResponse(
    {
      device_uuid: paired.device_uuid,
      agent_device_id: agentDeviceId,
      credential_id: paired.credential_id,
      key_prefix: generated.keyPrefix,
      device_secret: generated.secret, // Returned ONCE to agent; only SHA-256 hash stored server-side
      ingest_url: `${supabaseUrl}/functions/v1/ingest-telemetry`,
      paired_at: paired.paired_at,
    },
    201,
  );
});
