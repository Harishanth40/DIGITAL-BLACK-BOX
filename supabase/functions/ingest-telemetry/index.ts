// Digital Black Box — Authenticated Device Telemetry & Incident Ingestion Edge Function
// Validates revocable device credentials server-side via SHA-256 hash, enforces rate limiting,
// payload size limits, schema & timestamp checks, rejects simulated & sensitive fields,
// derives owner_id/device_id strictly from the credential record, and enforces atomic
// idempotent incident + snapshot + event ingestion via Postgres RPC.

import {
  ALLOWED_SEVERITIES,
  ALLOWED_VERIFICATION_STATUSES,
  findSensitiveField,
  isPercent,
  isSimulatedPayload,
  isValidTimestamp,
  jsonResponse,
  MAX_BATCH_ITEMS,
  MAX_PAYLOAD_BYTES,
  parseUtcEpochSeconds,
  readBoundedJson,
  sha256Hex,
} from "../_shared/security.ts";
import { initAdminContext } from "../_shared/supabase.ts";

const RATE_LIMIT_PER_MINUTE = 30;

function isMissingIngestEntitlementRpcError(err: { code?: string; message?: string } | null): boolean {
  if (!err) return false;
  const code = String(err.code || "").trim().toUpperCase();
  const msg = String(err.message || "").toLowerCase();
  return (
    code === "42883" ||
    code === "PGRST202" ||
    msg.includes("could not find the function") ||
    (msg.includes("check_device_ingest_entitlement") && msg.includes("does not exist"))
  );
}

function extractDeviceKey(req: Request): string {
  const headerKey = req.headers.get("X-BlackBox-Device-Key");
  if (headerKey && headerKey.trim()) return headerKey.trim();
  const auth = req.headers.get("Authorization") || "";
  if (auth.startsWith("Bearer dbb_")) {
    return auth.slice("Bearer ".length).trim();
  }
  return "";
}

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") {
    return jsonResponse({ error: "Method not allowed." }, 405);
  }

  const ctx = initAdminContext();
  if (!ctx.ok) {
    return jsonResponse({ error: ctx.error }, 500);
  }
  const { admin } = ctx;

  const rawDeviceKey = extractDeviceKey(req);
  if (!rawDeviceKey || !rawDeviceKey.startsWith("dbb_")) {
    return jsonResponse({ error: "Missing or malformed device credential." }, 401);
  }

  // Verify credential hash server-side and derive authoritative owner_id + device_id
  const secretHash = await sha256Hex(rawDeviceKey);
  const { data: cred, error: credErr } = await admin
    .from("device_credentials")
    .select("id, device_id, owner_id, status, devices!inner(id, status, owner_id)")
    .eq("secret_hash", secretHash)
    .maybeSingle();

  if (credErr || !cred) {
    return jsonResponse({ error: "Invalid device credential." }, 401);
  }
  if (cred.status !== "ACTIVE") {
    return jsonResponse({ error: `Device credential is ${cred.status}.` }, 401);
  }

  const deviceRel = Array.isArray(cred.devices) ? cred.devices[0] : cred.devices;
  if (!deviceRel || deviceRel.status !== "ACTIVE") {
    return jsonResponse({ error: "Device has been revoked." }, 403);
  }

  // Authoritative ownership — NEVER trust owner_id or device_id from request body
  const ownerId: string = cred.owner_id;
  const deviceId: string = cred.device_id;

  // Enforce per-device rate limit via timezone-safe Postgres bucket RPC
  const { data: withinLimit, error: rlErr } = await admin.rpc(
    "check_and_increment_ingest_rate_limit",
    { p_device_id: deviceId, p_max_requests: RATE_LIMIT_PER_MINUTE },
  );
  if (rlErr) {
    return jsonResponse({ error: "Rate-limit verification failed." }, 500);
  }
  if (withinLimit === false) {
    return jsonResponse(
      { error: "Rate limit exceeded. Retry with exponential backoff." },
      429,
      { "Retry-After": "60" },
    );
  }

  // Enforce subscription expiry & active-device quota EVEN WITHOUT customer login!
  // Automatically transitions overdue paid subscriptions to FREE/EXPIRED (or restores beta)
  // and non-destructively pauses excess devices (HTTP 402 -> agent backs off without revoking
  // credentials, resuming automatically when upgraded). Gracefully skips ONLY on pre-6C DBs.
  const { data: entRows, error: entErr } = await admin.rpc(
    "check_device_ingest_entitlement",
    { p_owner_id: ownerId, p_device_id: deviceId },
  );
  if (entErr) {
    if (!isMissingIngestEntitlementRpcError(entErr)) {
      return jsonResponse(
        {
          error: "Unable to verify subscription ingestion entitlement. Please retry shortly.",
          error_code: "ENTITLEMENT_LOOKUP_FAILED",
        },
        503,
        { "Retry-After": "60" },
      );
    }
  } else if (!Array.isArray(entRows) || entRows.length === 0) {
    return jsonResponse(
      {
        error: "Unable to resolve subscription ingestion entitlement.",
        error_code: "ENTITLEMENT_LOOKUP_FAILED",
      },
      503,
      { "Retry-After": "60" },
    );
  } else {
    const ent = entRows[0] as {
      allowed: boolean;
      error_code: string;
      plan_code: string;
      status: string;
      max_active_devices: number;
      active_device_count: number;
      device_rank: number;
    };
    if (!ent.allowed) {
      return jsonResponse(
        {
          error: `Cloud telemetry ingestion is paused for this device because your ${ent.plan_code} plan allows ${ent.max_active_devices} active device(s) (${ent.active_device_count} active). Local monitoring continues safely; revoke excess devices or upgrade to resume cloud sync automatically.`,
          error_code: ent.error_code || "PLAN_DEVICE_QUOTA_EXCEEDED",
          plan_code: ent.plan_code,
          subscription_status: ent.status,
          max_active_devices: Number(ent.max_active_devices),
          active_device_count: Number(ent.active_device_count),
          device_rank: Number(ent.device_rank),
        },
        402,
        { "Retry-After": "300" },
      );
    }
  }

  // Enforce payload size limit (<= 256 KiB) and JSON structure
  const parsed = await readBoundedJson(req, MAX_PAYLOAD_BYTES);
  if (!parsed.ok) {
    return jsonResponse({ error: parsed.error }, parsed.status);
  }

  const items = parsed.data.items;
  if (!Array.isArray(items) || items.length === 0) {
    return jsonResponse({ error: "Non-empty items array is required." }, 400);
  }
  if (items.length > MAX_BATCH_ITEMS) {
    return jsonResponse(
      { error: `Batch exceeds maximum of ${MAX_BATCH_ITEMS} items.` },
      400,
    );
  }

  const nowSec = Date.now() / 1000;
  const nowIso = new Date().toISOString();

  const acknowledgedKeys: string[] = [];
  const duplicateKeys: string[] = [];
  const rejected: Array<{ idempotency_key: string; reason: string }> = [];

  for (const rawItem of items) {
    if (!rawItem || typeof rawItem !== "object" || Array.isArray(rawItem)) {
      rejected.push({ idempotency_key: "", reason: "INVALID_ITEM_OBJECT" });
      continue;
    }

    const item = rawItem as Record<string, unknown>;
    const idempotencyKey = String(item.idempotency_key || "").trim();
    const payloadType = String(item.payload_type || "").toUpperCase();
    const envelope = (item.payload && typeof item.payload === "object"
      ? (item.payload as Record<string, unknown>)
      : item) as Record<string, unknown>;
    const data = (envelope.data && typeof envelope.data === "object"
      ? (envelope.data as Record<string, unknown>)
      : envelope) as Record<string, unknown>;

    if (idempotencyKey.length < 8 || idempotencyKey.length > 128) {
      rejected.push({ idempotency_key: idempotencyKey, reason: "INVALID_IDEMPOTENCY_KEY" });
      continue;
    }

    // 1. Reject simulated payloads strictly
    if (isSimulatedPayload(item) || isSimulatedPayload(envelope) || isSimulatedPayload(data)) {
      rejected.push({ idempotency_key: idempotencyKey, reason: "SIMULATED_DATA_REJECTED" });
      continue;
    }

    // 2. Reject sensitive fields anywhere inside the payload
    const sensitiveHit = findSensitiveField(data);
    if (sensitiveHit) {
      rejected.push({
        idempotency_key: idempotencyKey,
        reason: `SENSITIVE_FIELD_REJECTED:${sensitiveHit}`,
      });
      continue;
    }

    // 3. Handle TELEMETRY_BATCH (aggregated ~1-minute telemetry)
    if (payloadType === "TELEMETRY_BATCH") {
      const wStart = parseUtcEpochSeconds(data.window_start);
      const wEnd = parseUtcEpochSeconds(data.window_end);
      const sampleCount = Number(data.sample_count);

      if (
        !isValidTimestamp(wStart, nowSec) ||
        !isValidTimestamp(wEnd, nowSec) ||
        wStart! > wEnd! ||
        !Number.isInteger(sampleCount) ||
        sampleCount < 1 ||
        sampleCount > 10_000 ||
        !isPercent(data.cpu_avg) ||
        !isPercent(data.cpu_max) ||
        !isPercent(data.memory_avg) ||
        !isPercent(data.memory_max) ||
        !isPercent(data.disk_avg) ||
        !isPercent(data.disk_max)
      ) {
        rejected.push({ idempotency_key: idempotencyKey, reason: "INVALID_TELEMETRY_SCHEMA" });
        continue;
      }

      const netSent = Math.max(0, Math.trunc(Number(data.net_sent_bytes || 0)));
      const netRecv = Math.max(0, Math.trunc(Number(data.net_recv_bytes || 0)));

      const { data: insRows, error: insErr } = await admin
        .from("telemetry_batches")
        .upsert(
          {
            owner_id: ownerId,
            device_id: deviceId,
            idempotency_key: idempotencyKey,
            window_start: new Date(wStart! * 1000).toISOString(),
            window_end: new Date(wEnd! * 1000).toISOString(),
            sample_count: sampleCount,
            cpu_avg: data.cpu_avg,
            cpu_max: data.cpu_max,
            memory_avg: data.memory_avg,
            memory_max: data.memory_max,
            disk_avg: data.disk_avg,
            disk_max: data.disk_max,
            net_sent_bytes: netSent,
            net_recv_bytes: netRecv,
          },
          { onConflict: "device_id,idempotency_key", ignoreDuplicates: true },
        )
        .select("id");

      if (insErr) {
        rejected.push({ idempotency_key: idempotencyKey, reason: "STORAGE_WRITE_ERROR" });
        continue;
      }

      acknowledgedKeys.push(idempotencyKey);
      if (!insRows || insRows.length === 0) {
        duplicateKeys.push(idempotencyKey);
      }
      continue;
    }

    // 4. Handle INCIDENT atomically via Postgres RPC (incident + 5-min snapshot + timeline events)
    if (payloadType === "INCIDENT") {
      const occurredSec = parseUtcEpochSeconds(data.timestamp);
      const localIncId = String(data.id || "").trim();
      const title = String(data.title || "").trim().slice(0, 300);
      const severity = String(data.severity || "WARN").toUpperCase();
      const category = String(data.category || "RESOURCE").trim().slice(0, 64);
      const summary = String(data.summary || "").trim().slice(0, 2000);
      const verification = String(data.verification_status || "SUSPECTED").toUpperCase();
      const classification = String(data.classification || "RESOURCE_ANOMALY").slice(0, 64);
      const incidentType = String(data.incident_type || "UNKNOWN").slice(0, 64);
      const fingerprint = String(data.fingerprint || "").slice(0, 256);

      if (
        !isValidTimestamp(occurredSec, nowSec) ||
        localIncId.length < 3 ||
        title.length === 0 ||
        !ALLOWED_SEVERITIES.has(severity) ||
        !ALLOWED_VERIFICATION_STATUSES.has(verification)
      ) {
        rejected.push({ idempotency_key: idempotencyKey, reason: "INVALID_INCIDENT_SCHEMA" });
        continue;
      }

      const snapshot = (data.metrics_snapshot && typeof data.metrics_snapshot === "object"
        ? (data.metrics_snapshot as Record<string, unknown>)
        : {}) as Record<string, unknown>;
      const history = Array.isArray(snapshot.history) ? snapshot.history.slice(-360) : [];
      const relMap =
        data.relationship_map && typeof data.relationship_map === "object"
          ? data.relationship_map
          : {};
      const detCtx =
        snapshot.detection_context && typeof snapshot.detection_context === "object"
          ? snapshot.detection_context
          : {};
      const timeline = Array.isArray(data.timeline) ? data.timeline.slice(0, 100) : [];

      const { data: rpcRows, error: rpcErr } = await admin.rpc("ingest_incident_atomic", {
        p_owner_id: ownerId,
        p_device_id: deviceId,
        p_local_incident_id: localIncId,
        p_idempotency_key: idempotencyKey,
        p_occurred_at: new Date(occurredSec! * 1000).toISOString(),
        p_title: title,
        p_severity: severity,
        p_category: category,
        p_summary: summary,
        p_verification_status: verification,
        p_classification: classification,
        p_incident_type: incidentType,
        p_fingerprint: fingerprint,
        p_window_seconds: Math.max(30, Math.min(3600, Number(snapshot.window_seconds || 300))),
        p_sample_count: Math.max(0, Number(snapshot.sample_count || history.length)),
        p_cpu_peak: Math.max(0, Math.min(100, Number(snapshot.cpu_peak || 0))),
        p_memory_peak: Math.max(0, Math.min(100, Number(snapshot.memory_peak || 0))),
        p_disk_peak: Math.max(0, Math.min(100, Number(snapshot.disk_peak || 0))),
        p_duration_seconds: Math.max(0, Number(snapshot.duration_seconds || 0)),
        p_telemetry_series: history,
        p_relationship_map: relMap,
        p_detection_context: detCtx,
        p_events: timeline,
      });

      if (rpcErr || !Array.isArray(rpcRows) || rpcRows.length === 0) {
        rejected.push({ idempotency_key: idempotencyKey, reason: "INCIDENT_INSERT_FAILED" });
        continue;
      }

      const rpcRow = rpcRows[0] as { incident_uuid: string; was_duplicate: boolean };
      acknowledgedKeys.push(idempotencyKey);
      if (rpcRow.was_duplicate) {
        duplicateKeys.push(idempotencyKey);
      }
      continue;
    }

    // 5. Low-priority standalone real EVENT items: acknowledge cleanly to keep free-tier storage lean
    if (payloadType === "EVENT") {
      const evTs = parseUtcEpochSeconds(data.timestamp);
      if (!isValidTimestamp(evTs, nowSec)) {
        rejected.push({ idempotency_key: idempotencyKey, reason: "INVALID_EVENT_TIMESTAMP" });
        continue;
      }
      acknowledgedKeys.push(idempotencyKey);
      continue;
    }

    rejected.push({ idempotency_key: idempotencyKey, reason: `UNSUPPORTED_TYPE:${payloadType}` });
  }

  // Update device & credential last-seen timestamps
  await admin
    .from("devices")
    .update({ last_seen_at: nowIso })
    .eq("id", deviceId)
    .eq("owner_id", ownerId);
  await admin
    .from("device_credentials")
    .update({ last_used_at: nowIso })
    .eq("id", cred.id);

  return jsonResponse({
    device_id: deviceId,
    acknowledged_keys: acknowledgedKeys,
    duplicate_keys: duplicateKeys,
    rejected,
  });
});
