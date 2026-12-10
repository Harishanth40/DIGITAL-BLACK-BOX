// Digital Black Box — Authenticated Customer Device & Retention Management Edge Function
// Requires a valid Supabase Auth user JWT (verify_jwt = true).
// Derives owner_id strictly from verified auth.getUser(); never trusts client-supplied owner IDs.
// Revoked devices are permanently revoked and cannot be reactivated via rotation or pairing.

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  generateDeviceSecret,
  generatePairingCode,
  jsonResponse,
  readBoundedJson,
  sha256Hex,
} from "../_shared/security.ts";

function isMissingEntitlementRpcError(err: { code?: string; message?: string } | null): boolean {
  if (!err) return false;
  const code = String(err.code || "").trim().toUpperCase();
  const msg = String(err.message || "").toLowerCase();
  return (
    code === "42883" ||
    code === "PGRST202" ||
    msg.includes("could not find the function") ||
    (msg.includes("get_effective_entitlements") && msg.includes("does not exist"))
  );
}

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") {
    return jsonResponse({ error: "Method not allowed." }, 405);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY") || Deno.env.get("SUPABASE_PUBLISHABLE_KEY");

  if (!supabaseUrl || !serviceRoleKey || !anonKey) {
    return jsonResponse({ error: "Server configuration incomplete." }, 500);
  }

  const authHeader = req.headers.get("Authorization") || "";
  if (!authHeader.startsWith("Bearer ")) {
    return jsonResponse({ error: "Missing bearer token." }, 401);
  }
  const jwt = authHeader.slice("Bearer ".length).trim();

  // Verify user JWT with Supabase Auth
  const authClient = createClient(supabaseUrl, anonKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data: userData, error: userErr } = await authClient.auth.getUser(jwt);
  if (userErr || !userData?.user) {
    return jsonResponse({ error: "Invalid or expired user session." }, 401);
  }
  const userId = userData.user.id;

  const parsed = await readBoundedJson(req, 16_384);
  if (!parsed.ok) {
    return jsonResponse({ error: parsed.error }, parsed.status);
  }
  const body = parsed.data;
  const action = String(body.action || "").trim();

  const admin = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  // -------------------------------------------------------------------------
  // Action 1: Generate short-lived, single-use pairing code
  // -------------------------------------------------------------------------
  if (action === "create_pairing_code") {
    const label = String(body.label || "Workstation").trim().slice(0, 120) || "Workstation";
    const ttlMinutes = Math.max(1, Math.min(30, Number(body.ttl_minutes || 10)));
    const targetDeviceId = body.target_device_id ? String(body.target_device_id).trim() : null;

    if (targetDeviceId) {
      const { data: dev, error: devErr } = await admin
        .from("devices")
        .select("id, owner_id, status")
        .eq("id", targetDeviceId)
        .eq("owner_id", userId)
        .maybeSingle();
      if (devErr || !dev) {
        return jsonResponse({ error: "Target device not found." }, 404);
      }
      if (dev.status === "REVOKED") {
        return jsonResponse(
          { error: "Revoked devices cannot be paired or reactivated." },
          403,
        );
      }
    } else {
      // Phase 6A: Fail-closed active-device quota enforcement before issuing a new enrollment code.
      // Gracefully skips ONLY when Phase 6A RPC is not yet deployed on a pre-6A DB;
      // any other entitlement lookup failure returns 503 so errors can never bypass quotas.
      const { data: entRows, error: entErr } = await admin.rpc(
        "get_effective_entitlements",
        { p_owner_id: userId },
      );
      if (entErr) {
        if (!isMissingEntitlementRpcError(entErr)) {
          return jsonResponse(
            {
              error: "Unable to verify subscription device quota. Please retry shortly.",
              error_code: "ENTITLEMENT_LOOKUP_FAILED",
            },
            503,
          );
        }
      } else if (!Array.isArray(entRows) || entRows.length === 0) {
        return jsonResponse(
          {
            error: "Unable to resolve account entitlements. New device enrollment is paused.",
            error_code: "ENTITLEMENT_LOOKUP_FAILED",
          },
          503,
        );
      } else {
        const ent = entRows[0] as {
          active_device_count: number;
          max_active_devices: number;
          plan_code: string;
        };
        if (
          !Number.isFinite(Number(ent.max_active_devices)) ||
          Number(ent.active_device_count) >= Number(ent.max_active_devices)
        ) {
          return jsonResponse(
            {
              error: `Active device limit reached (${ent.active_device_count}/${ent.max_active_devices} on ${ent.plan_code} plan). Revoke an unused device or upgrade your plan.`,
              error_code: "DEVICE_QUOTA_EXCEEDED",
              plan_code: ent.plan_code,
              active_device_count: Number(ent.active_device_count),
              max_active_devices: Number(ent.max_active_devices),
            },
            403,
          );
        }
      }
    }

    const code = generatePairingCode();
    const codeHash = await sha256Hex(code.normalized);
    const expiresAt = new Date(Date.now() + ttlMinutes * 60_000).toISOString();

    const { data: inserted, error: insErr } = await admin
      .from("pairing_codes")
      .insert({
        owner_id: userId,
        target_device_id: targetDeviceId,
        code_hash: codeHash,
        code_prefix: code.prefix,
        label,
        expires_at: expiresAt,
      })
      .select("id, code_prefix, label, expires_at, target_device_id")
      .single();

    if (insErr || !inserted) {
      return jsonResponse({ error: "Failed to create pairing code." }, 500);
    }

    return jsonResponse(
      {
        pairing_code_id: inserted.id,
        pairing_code: code.raw, // Returned ONCE; only hash stored server-side
        code_prefix: inserted.code_prefix,
        label: inserted.label,
        target_device_id: inserted.target_device_id,
        expires_at: inserted.expires_at,
      },
      201,
    );
  }

  // -------------------------------------------------------------------------
  // Action 2: Revoke device, all active credentials, and pending target codes
  // -------------------------------------------------------------------------
  if (action === "revoke_device") {
    const deviceId = String(body.device_id || "").trim();
    const reason = String(body.reason || "Revoked by account owner").trim().slice(0, 200);
    if (!deviceId) {
      return jsonResponse({ error: "device_id is required." }, 400);
    }

    const { data: device, error: devErr } = await admin
      .from("devices")
      .select("id, owner_id, status")
      .eq("id", deviceId)
      .eq("owner_id", userId)
      .maybeSingle();

    if (devErr || !device) {
      return jsonResponse({ error: "Device not found." }, 404);
    }

    const nowIso = new Date().toISOString();
    const { error: updDevErr } = await admin
      .from("devices")
      .update({ status: "REVOKED", revoked_at: nowIso })
      .eq("id", deviceId)
      .eq("owner_id", userId);

    if (updDevErr) {
      return jsonResponse({ error: "Failed to revoke device." }, 500);
    }

    await admin
      .from("device_credentials")
      .update({ status: "REVOKED", revoked_at: nowIso, revoked_reason: reason })
      .eq("device_id", deviceId)
      .eq("owner_id", userId)
      .eq("status", "ACTIVE");

    // Invalidate any unused pairing/rotation codes targeting this device
    await admin
      .from("pairing_codes")
      .update({ revoked_at: nowIso })
      .eq("target_device_id", deviceId)
      .eq("owner_id", userId)
      .is("used_at", null)
      .is("revoked_at", null);

    return jsonResponse({
      device_id: deviceId,
      status: "REVOKED",
      revoked_at: nowIso,
    });
  }

  // -------------------------------------------------------------------------
  // Action 3: Rotate device credentials (ACTIVE devices only; refuses REVOKED)
  // -------------------------------------------------------------------------
  if (action === "rotate_credentials") {
    const deviceId = String(body.device_id || "").trim();
    const mode = String(body.mode || "pairing_code").trim();
    if (!deviceId) {
      return jsonResponse({ error: "device_id is required." }, 400);
    }

    const { data: device, error: devErr } = await admin
      .from("devices")
      .select("id, owner_id, agent_device_id, label, status")
      .eq("id", deviceId)
      .eq("owner_id", userId)
      .maybeSingle();

    if (devErr || !device) {
      return jsonResponse({ error: "Device not found." }, 404);
    }

    if (device.status === "REVOKED") {
      return jsonResponse(
        { error: "Cannot rotate credentials for a revoked device. Register a new device identity." },
        403,
      );
    }

    if (mode === "direct") {
      const generated = generateDeviceSecret();
      const secretHash = await sha256Hex(generated.secret);
      const { data: rotatedRows, error: rotErr } = await admin.rpc(
        "atomic_rotate_device_credential",
        {
          p_owner_id: userId,
          p_device_id: deviceId,
          p_key_prefix: generated.keyPrefix,
          p_secret_hash: secretHash,
        },
      );

      if (rotErr || !Array.isArray(rotatedRows) || rotatedRows.length === 0) {
        const msg = rotErr?.message || "";
        if (msg.includes("REVOKED_DEVICE_CANNOT_BE_ROTATED")) {
          return jsonResponse({ error: "Cannot rotate credentials for a revoked device." }, 403);
        }
        return jsonResponse({ error: "Failed to rotate credentials." }, 500);
      }

      const row = rotatedRows[0] as { credential_id: string; rotated_at: string };
      return jsonResponse({
        device_id: deviceId,
        credential_id: row.credential_id,
        key_prefix: generated.keyPrefix,
        device_secret: generated.secret, // Shown ONCE
        rotated_at: row.rotated_at,
      });
    }

    const nowIso = new Date().toISOString();

    // Immediately invalidate prior active credentials & prior unused rotation codes
    await admin
      .from("device_credentials")
      .update({
        status: "ROTATED",
        revoked_at: nowIso,
        revoked_reason: "Credential rotated by owner",
      })
      .eq("device_id", deviceId)
      .eq("owner_id", userId)
      .eq("status", "ACTIVE");

    await admin
      .from("pairing_codes")
      .update({ revoked_at: nowIso })
      .eq("target_device_id", deviceId)
      .eq("owner_id", userId)
      .is("used_at", null)
      .is("revoked_at", null);

    // Issue a 10-minute single-use rotation pairing code bound to this ACTIVE device
    const code = generatePairingCode();
    const codeHash = await sha256Hex(code.normalized);
    const expiresAt = new Date(Date.now() + 10 * 60_000).toISOString();

    const { data: pc, error: pcErr } = await admin
      .from("pairing_codes")
      .insert({
        owner_id: userId,
        target_device_id: deviceId,
        code_hash: codeHash,
        code_prefix: code.prefix,
        label: device.label,
        expires_at: expiresAt,
      })
      .select("id, code_prefix, expires_at")
      .single();

    if (pcErr || !pc) {
      return jsonResponse({ error: "Failed to issue rotation pairing code." }, 500);
    }

    return jsonResponse({
      device_id: deviceId,
      rotated_at: nowIso,
      pairing_code_id: pc.id,
      pairing_code: code.raw,
      code_prefix: pc.code_prefix,
      expires_at: pc.expires_at,
    });
  }

  // -------------------------------------------------------------------------
  // Action 4: Configure & enforce bounded telemetry + incident retention
  // -------------------------------------------------------------------------
  if (action === "enforce_retention") {
    let retentionDays = Math.max(1, Math.min(90, Number(body.retention_days || 14)));
    let incidentRetentionDays = Math.max(
      7,
      Math.min(365, Number(body.incident_retention_days || 90)),
    );

    // Phase 6A: Fail-closed retention clamping to plan entitlements when Phase 6A RPC is deployed.
    const { data: entRows, error: entErr } = await admin.rpc(
      "get_effective_entitlements",
      { p_owner_id: userId },
    );
    if (entErr) {
      if (!isMissingEntitlementRpcError(entErr)) {
        return jsonResponse(
          {
            error: "Unable to verify plan retention limits. Please retry shortly.",
            error_code: "ENTITLEMENT_LOOKUP_FAILED",
          },
          503,
        );
      }
    } else if (!Array.isArray(entRows) || entRows.length === 0) {
      return jsonResponse(
        {
          error: "Unable to resolve plan retention limits.",
          error_code: "ENTITLEMENT_LOOKUP_FAILED",
        },
        503,
      );
    } else {
      const ent = entRows[0] as {
        telemetry_retention_days: number;
        incident_retention_days: number;
      };
      retentionDays = Math.min(retentionDays, Math.max(1, Number(ent.telemetry_retention_days || 3)));
      incidentRetentionDays = Math.min(
        incidentRetentionDays,
        Math.max(7, Number(ent.incident_retention_days || 14)),
      );
    }

    await admin
      .from("profiles")
      .update({
        retention_days: retentionDays,
        incident_retention_days: incidentRetentionDays,
      })
      .eq("id", userId);

    const { data: purgeSummary, error: purgeErr } = await admin.rpc(
      "purge_expired_cloud_telemetry",
      {
        p_owner_id: userId,
        p_fallback_retention_days: retentionDays,
        p_fallback_incident_retention_days: incidentRetentionDays,
      },
    );

    if (purgeErr) {
      return jsonResponse({ error: "Retention cleanup failed." }, 500);
    }

    const summary = (purgeSummary && typeof purgeSummary === "object"
      ? purgeSummary
      : {}) as Record<string, unknown>;

    return jsonResponse({
      retention_days: retentionDays,
      incident_retention_days: incidentRetentionDays,
      purged_telemetry_batches: Number(summary.purged_telemetry_batches || 0),
      purged_incidents: Number(summary.purged_incidents || 0),
      purged_pairing_codes: Number(summary.purged_pairing_codes || 0),
    });
  }

  return jsonResponse({ error: `Unsupported action: ${action}` }, 400);
});
