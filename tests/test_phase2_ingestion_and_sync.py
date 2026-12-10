"""
Phase 2 Automated Tests (MOCKED Supabase Edge Functions + REAL SQLite sync_queue & Agent).
Tests secure pairing, credential revocation/rotation, unauthorized ingestion rejection,
forged ownership rejection, duplicate upload idempotency, simulated & sensitive data rejection,
rate limiting, payload size limits, exponential backoff, and offline-to-online recovery.
"""

import hashlib
import json
import os
import tempfile
import time
import unittest
import uuid

import database
from agent.config import AgentConfig
from agent.credentials import DeviceCredentialStore
from agent.runner import BlackBoxAgent
from agent.sync_buffer import OfflineSyncBuffer
from agent.sync_worker import CloudSyncWorker
from cloud.config import CloudConfig
from cloud.supabase_client import SupabaseClient, SupabaseError

SENSITIVE_TOKENS = (
    "password", "passwd", "secret", "token", "credential", "apikey",
    "api_key", "authorization", "cookie", "cmdline", "environ", "username",
    "keystroke", "private_key",
)


def _find_sensitive(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if any(t in kl for t in SENSITIVE_TOKENS):
                return k
            hit = _find_sensitive(v)
            if hit:
                return hit
    elif isinstance(obj, list):
        for item in obj:
            hit = _find_sensitive(item)
            if hit:
                return hit
    return None


class MockEdgeIngestServer:
    """Mirrors supabase/functions/pair-device and ingest-telemetry server-side security rules."""

    def __init__(self, rate_limit_per_min=30, pairing_rate_limit_per_min=10, max_payload_bytes=262_144):
        self.rate_limit_per_min = rate_limit_per_min
        self.pairing_rate_limit_per_min = pairing_rate_limit_per_min
        self.max_payload_bytes = max_payload_bytes
        self.offline = False
        self.pairing_codes = {}  # code_hash -> dict
        self.devices = {}  # device_uuid -> dict
        self.credentials = {}  # secret_hash -> dict
        self.telemetry_rows = {}  # (device_uuid, idempotency_key) -> dict
        self.incident_rows = {}  # (device_uuid, idempotency_key) -> dict
        self.incident_local_ids = set()  # (device_uuid, local_incident_id)
        self.snapshot_rows = {}  # incident_uuid -> dict
        self.request_counts = {}  # device_uuid -> int
        self.pairing_attempts = 0

    def issue_pairing_code(self, owner_id, ttl_seconds=600, target_device_id=None, label="Node"):
        raw = f"PAIR-{uuid.uuid4().hex[:4].upper()}-{uuid.uuid4().hex[:4].upper()}"
        norm = raw.replace("-", "")
        h = hashlib.sha256(norm.encode("utf-8")).hexdigest()
        self.pairing_codes[h] = {
            "owner_id": owner_id,
            "target_device_id": target_device_id,
            "label": label,
            "expires_at": time.time() + ttl_seconds,
            "used_at": None,
        }
        return raw

    def revoke_device(self, device_uuid):
        self.devices[device_uuid]["status"] = "REVOKED"
        for cred in self.credentials.values():
            if cred["device_id"] == device_uuid:
                cred["status"] = "REVOKED"

    def _resp(self, status, data, headers=None):
        h = {"content-type": "application/json"}
        if headers:
            h.update(headers)
        return status, h, json.dumps(data).encode("utf-8")

    def transport(self, method, url, headers, body_bytes, timeout):
        if self.offline:
            raise SupabaseError("Network unreachable", status_code=503, error_code="NETWORK_UNREACHABLE")

        if body_bytes and len(body_bytes) > self.max_payload_bytes:
            return self._resp(413, {"error": "Payload exceeds maximum allowed size."})

        body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}

        # -------- pair-device (rate-limited + atomic + blocks revoked reactivation) --------
        if url.endswith("/functions/v1/pair-device"):
            self.pairing_attempts += 1
            if self.pairing_attempts > self.pairing_rate_limit_per_min:
                return self._resp(429, {"error": "Too many pairing attempts."}, headers={"retry-after": "60"})

            norm = "".join(c for c in str(body.get("pairing_code", "")).upper() if c.isalnum())
            code_hash = hashlib.sha256(norm.encode("utf-8")).hexdigest()
            pc = self.pairing_codes.get(code_hash)
            if not pc or pc["used_at"] is not None or pc["expires_at"] <= time.time():
                return self._resp(401, {"error": "Pairing code is invalid, already used, or expired."})

            owner_id = pc["owner_id"]  # Never trust body.owner_id!
            agent_dev_id = body.get("agent_device_id", "")

            # Atomic check: refuse to reactivate any REVOKED device (by target_device_id OR agent_device_id)
            if pc["target_device_id"]:
                existing = self.devices.get(pc["target_device_id"])
                if not existing or existing["owner_id"] != owner_id:
                    return self._resp(404, {"error": "Target device not found."})
                if existing["status"] == "REVOKED":
                    return self._resp(403, {"error": "Revoked devices cannot be reactivated."})
                dev_uuid = existing["id"]
            else:
                existing = next(
                    (
                        d for d in self.devices.values()
                        if d["owner_id"] == owner_id and d["agent_device_id"] == agent_dev_id
                    ),
                    None,
                )
                if existing and existing["status"] == "REVOKED":
                    return self._resp(403, {"error": "Revoked devices cannot be reactivated."})
                dev_uuid = existing["id"] if existing else str(uuid.uuid4())

            pc["used_at"] = time.time()
            self.devices[dev_uuid] = {
                "id": dev_uuid,
                "owner_id": owner_id,
                "agent_device_id": agent_dev_id,
                "status": "ACTIVE",
            }
            # Rotate any prior active credential for this device
            for c in self.credentials.values():
                if c["device_id"] == dev_uuid and c["status"] == "ACTIVE":
                    c["status"] = "ROTATED"

            secret = f"dbb_live_{uuid.uuid4().hex[:8]}_{uuid.uuid4().hex}"
            secret_hash = hashlib.sha256(secret.encode("utf-8")).hexdigest()
            cred_id = str(uuid.uuid4())
            self.credentials[secret_hash] = {
                "id": cred_id,
                "device_id": dev_uuid,
                "owner_id": owner_id,
                "status": "ACTIVE",
            }
            return self._resp(
                201,
                {
                    "device_uuid": dev_uuid,
                    "agent_device_id": body.get("agent_device_id", ""),
                    "credential_id": cred_id,
                    "key_prefix": secret[:17],
                    "device_secret": secret,
                    "ingest_url": "https://mockproj.supabase.co/functions/v1/ingest-telemetry",
                    "paired_at": "2026-12-10T05:30:00Z",
                },
            )

        # -------- ingest-telemetry --------
        if url.endswith("/functions/v1/ingest-telemetry"):
            raw_key = headers.get("X-BlackBox-Device-Key", "")
            if not raw_key.startswith("dbb_"):
                return self._resp(401, {"error": "Missing or malformed device credential."})
            cred = self.credentials.get(hashlib.sha256(raw_key.encode("utf-8")).hexdigest())
            if not cred or cred["status"] != "ACTIVE":
                return self._resp(401, {"error": "Invalid or rotated device credential."})
            dev = self.devices.get(cred["device_id"])
            if not dev or dev["status"] != "ACTIVE":
                return self._resp(403, {"error": "Device has been revoked."})

            # Rate limiting
            dev_id = dev["id"]
            owner_id = cred["owner_id"]
            self.request_counts[dev_id] = self.request_counts.get(dev_id, 0) + 1
            if self.request_counts[dev_id] > self.rate_limit_per_min:
                return self._resp(429, {"error": "Rate limit exceeded."}, headers={"retry-after": "30"})

            ack, dups, rej = [], [], []
            for item in body.get("items") or []:
                key = str(item.get("idempotency_key", ""))
                ptype = str(item.get("payload_type", "")).upper()
                env = item.get("payload") or {}
                data = env.get("data") if isinstance(env.get("data"), dict) else env

                # Reject simulated payloads
                if (
                    data.get("is_simulated")
                    or str(data.get("verification_status", "")).upper() == "SIMULATED"
                    or str(data.get("id", "")).upper().startswith("SIM")
                    or "SIMULATED" in str(data.get("title", "")).upper()
                ):
                    rej.append({"idempotency_key": key, "reason": "SIMULATED_DATA_REJECTED"})
                    continue

                # Reject sensitive fields
                hit = _find_sensitive(data)
                if hit:
                    rej.append({"idempotency_key": key, "reason": f"SENSITIVE_FIELD_REJECTED:{hit}"})
                    continue

                if ptype == "TELEMETRY_BATCH":
                    rk = (dev_id, key)
                    if rk in self.telemetry_rows:
                        ack.append(key)
                        dups.append(key)
                    else:
                        # Store using authoritative owner_id & device_id (ignoring any forged body fields!)
                        self.telemetry_rows[rk] = {
                            "owner_id": owner_id,
                            "device_id": dev_id,
                            "data": data,
                        }
                        ack.append(key)
                elif ptype == "INCIDENT":
                    rk = (dev_id, key)
                    loc_key = (dev_id, str(data.get("id") or ""))
                    if rk in self.incident_rows or loc_key in self.incident_local_ids:
                        ack.append(key)
                        dups.append(key)
                    else:
                        inc_uuid = str(uuid.uuid4())
                        self.incident_rows[rk] = {
                            "id": inc_uuid,
                            "owner_id": owner_id,
                            "device_id": dev_id,
                            "local_incident_id": data.get("id"),
                            "verification_status": data.get("verification_status"),
                        }
                        self.incident_local_ids.add(loc_key)
                        self.snapshot_rows[inc_uuid] = data.get("metrics_snapshot") or {}
                        ack.append(key)
                elif ptype == "EVENT":
                    ack.append(key)
                else:
                    rej.append({"idempotency_key": key, "reason": "UNSUPPORTED_TYPE"})

            return self._resp(
                200,
                {
                    "device_id": dev_id,
                    "acknowledged_keys": ack,
                    "duplicate_keys": dups,
                    "rejected": rej,
                },
            )

        return self._resp(404, {"error": "Not found"})


class TestPhase2IngestionAndSync(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "sync_test.db")
        self.identity_file = os.path.join(self.tmpdir.name, "device_identity.json")
        self.cred_file = os.path.join(self.tmpdir.name, "device_credentials.json")
        database.init_db(db_path=self.db_path)

        self.server = MockEdgeIngestServer()
        self.cloud_cfg = CloudConfig(
            supabase_url="https://mockproj.supabase.co",
            supabase_publishable_key="sb_publishable_mock",
        )
        self.client = SupabaseClient(config=self.cloud_cfg, transport=self.server.transport)
        self.cred_store = DeviceCredentialStore(self.cred_file)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _pair_agent(self, owner_id="owner-alpha", target_device_id=None, enabled=True):
        code = self.server.issue_pairing_code(owner_id, target_device_id=target_device_id)
        cfg = AgentConfig(
            db_path=self.db_path,
            identity_file=self.identity_file,
            credential_file=self.cred_file,
            cloud_sync_enabled=enabled,
            supabase_url=self.cloud_cfg.supabase_url,
            supabase_publishable_key=self.cloud_cfg.supabase_publishable_key,
        )
        agent = BlackBoxAgent(config=cfg, supabase_client=self.client)
        summary = agent.pair_with_code(code, label="Test-Node")
        return agent, code, summary

    def test_cloud_sync_disabled_by_default(self):
        cfg = AgentConfig(
            db_path=self.db_path,
            identity_file=self.identity_file,
            credential_file=self.cred_file,
        )
        self.assertFalse(cfg.cloud_sync_enabled)
        worker = CloudSyncWorker(
            credential_store=self.cred_store,
            db_path=self.db_path,
            enabled=cfg.cloud_sync_enabled,
            supabase_client=self.client,
        )
        self.assertEqual(worker.sync_once()["status"], "DISABLED")

    def test_single_use_pairing_code_replay_and_expiry_rejection(self):
        agent, used_code, summary = self._pair_agent("owner-1")
        self.assertTrue(self.cred_store.is_paired())
        self.assertNotIn("device_secret", self.cred_store.redacted_summary())
        self.assertTrue(summary["key_prefix"].startswith("dbb_live_"))

        # Replay of the same pairing code MUST fail with 401
        with self.assertRaises(SupabaseError) as ctx:
            agent.pair_with_code(used_code)
        self.assertEqual(ctx.exception.status_code, 401)

        # Expired pairing code MUST fail with 401
        expired_code = self.server.issue_pairing_code("owner-1", ttl_seconds=-10)
        with self.assertRaises(SupabaseError) as ctx2:
            agent.pair_with_code(expired_code)
        self.assertEqual(ctx2.exception.status_code, 401)

    def test_credential_rotation_on_active_device_and_revoked_cannot_be_reactivated(self):
        agent, _, summary = self._pair_agent("owner-1", enabled=True)
        old_secret = self.cred_store.load()["device_secret"]

        # Queue one telemetry batch
        sync_buf = OfflineSyncBuffer(agent.identity_manager.load_or_create()["device_id"], db_path=self.db_path)
        sync_buf.enqueue_telemetry_batch(
            [{"timestamp": time.time() - 5, "cpu_percent": 20.0, "memory_percent": 40.0, "disk_percent": 50.0, "net_sent": 10, "net_recv": 20}]
        )

        # Rotate credentials on ACTIVE device via single-use rotation pairing code
        rot_code = self.server.issue_pairing_code(
            "owner-1", target_device_id=summary["cloud_device_uuid"]
        )
        agent.pair_with_code(rot_code)
        new_secret = self.cred_store.load()["device_secret"]
        self.assertNotEqual(old_secret, new_secret)

        # Old rotated key MUST fail with 401
        st_old, _, _ = self.client.ingest_batch(
            self.cloud_cfg.ingest_endpoint, old_secret, []
        )
        self.assertEqual(st_old, 401)

        # New key uploads buffered batch cleanly
        res_ok = agent.sync_worker.sync_once()
        self.assertEqual(res_ok["status"], "OK")
        self.assertEqual(res_ok["acknowledged"], 1)
        self.assertEqual(database.get_sync_queue_stats(db_path=self.db_path)["total"], 0)

        # Now REVOKE the device -> ingestion pauses with AUTH_REVOKED and preserves queue
        sync_buf.enqueue_telemetry_batch(
            [{"timestamp": time.time() - 2, "cpu_percent": 25.0, "memory_percent": 42.0, "disk_percent": 50.0, "net_sent": 10, "net_recv": 20}]
        )
        self.server.revoke_device(summary["cloud_device_uuid"])
        res_rev = agent.sync_worker.sync_once()
        self.assertEqual(res_rev["status"], "AUTH_REVOKED")
        self.assertEqual(database.get_sync_queue_stats(db_path=self.db_path)["failed"], 1)

        # Revoked device MUST NOT be reactivated via target pairing OR generic pairing with same agent_device_id
        target_code = self.server.issue_pairing_code(
            "owner-1", target_device_id=summary["cloud_device_uuid"]
        )
        with self.assertRaises(SupabaseError) as ctx_target:
            agent.pair_with_code(target_code)
        self.assertEqual(ctx_target.exception.status_code, 403)

        generic_code = self.server.issue_pairing_code("owner-1")
        with self.assertRaises(SupabaseError) as ctx_generic:
            agent.pair_with_code(generic_code)
        self.assertEqual(ctx_generic.exception.status_code, 403)

    def test_pairing_attempt_rate_limiting_and_idempotent_incident_dedup_by_local_id(self):
        self.server.pairing_rate_limit_per_min = 2
        agent, _, _ = self._pair_agent("owner-pair-rl", enabled=True)
        secret = self.cred_store.load()["device_secret"]

        # 2nd attempt (invalid code) gets 401, 3rd attempt exceeds rate limit -> 429
        with self.assertRaises(SupabaseError) as ctx2:
            agent.pair_with_code("BAD0-CODE-0001")
        self.assertEqual(ctx2.exception.status_code, 401)

        with self.assertRaises(SupabaseError) as ctx3:
            agent.pair_with_code("BAD0-CODE-0002")
        self.assertEqual(ctx3.exception.status_code, 429)

        # Idempotent incident ingestion: duplicate local_incident_id with a different idempotency_key is cleanly deduplicated
        now = time.time()
        inc_payload = {
            "id": "INC-20261210-120000-ABCD",
            "timestamp": now,
            "title": "SUSPECTED SUSTAINED CPU ANOMALY (90.0%)",
            "severity": "WARN",
            "category": "RESOURCE",
            "summary": "Sustained anomaly",
            "verification_status": "SUSPECTED",
            "metrics_snapshot": {"window_seconds": 300, "history": []},
            "timeline": [],
        }
        st1, _, b1 = self.client.ingest_batch(
            self.cloud_cfg.ingest_endpoint,
            secret,
            [{"idempotency_key": "inc-idem-key-0001", "payload_type": "INCIDENT", "payload": {"data": inc_payload}}],
        )
        st2, _, b2 = self.client.ingest_batch(
            self.cloud_cfg.ingest_endpoint,
            secret,
            [{"idempotency_key": "inc-idem-key-0002", "payload_type": "INCIDENT", "payload": {"data": inc_payload}}],
        )
        self.assertEqual(st1, 200)
        self.assertEqual(st2, 200)
        self.assertEqual(b1["duplicate_keys"], [])
        self.assertEqual(b2["duplicate_keys"], ["inc-idem-key-0002"])
        self.assertEqual(len(self.server.incident_rows), 1)

    def test_unauthorized_ingestion_and_forged_ownership_ignored(self):
        _, _, summary = self._pair_agent("real-owner-uuid", enabled=True)
        secret = self.cred_store.load()["device_secret"]

        # Missing/invalid key -> 401
        st_bad, _, _ = self.client.ingest_batch(
            self.cloud_cfg.ingest_endpoint, "dbb_live_invalid_secret", [{"idempotency_key": "k12345678"}]
        )
        self.assertEqual(st_bad, 401)

        # Forged owner_id & device_id inside payload MUST be ignored in favor of credential's owner
        now = time.time()
        st, _, body = self.client.ingest_batch(
            self.cloud_cfg.ingest_endpoint,
            secret,
            [
                {
                    "idempotency_key": "forged-owner-key-001",
                    "payload_type": "TELEMETRY_BATCH",
                    "payload": {
                        "owner_id": "attacker-owner-uuid",
                        "device_id": "attacker-device-uuid",
                        "data": {
                            "owner_id": "attacker-owner-uuid",
                            "window_start": now - 60,
                            "window_end": now,
                            "sample_count": 60,
                            "cpu_avg": 10.0, "cpu_max": 20.0,
                            "memory_avg": 30.0, "memory_max": 35.0,
                            "disk_avg": 40.0, "disk_max": 40.0,
                        },
                    },
                }
            ],
        )
        self.assertEqual(st, 200)
        stored = self.server.telemetry_rows[(summary["cloud_device_uuid"], "forged-owner-key-001")]
        self.assertEqual(stored["owner_id"], "real-owner-uuid")
        self.assertEqual(stored["device_id"], summary["cloud_device_uuid"])

    def test_duplicate_upload_idempotency_and_simulated_and_sensitive_rejection(self):
        _, _, summary = self._pair_agent("owner-1", enabled=True)
        secret = self.cred_store.load()["device_secret"]
        now = time.time()

        batch_item = {
            "idempotency_key": "dup-batch-key-0001",
            "payload_type": "TELEMETRY_BATCH",
            "payload": {
                "data": {
                    "window_start": now - 60,
                    "window_end": now,
                    "sample_count": 60,
                    "cpu_avg": 15.0, "cpu_max": 25.0,
                    "memory_avg": 45.0, "memory_max": 50.0,
                    "disk_avg": 50.0, "disk_max": 50.0,
                }
            },
        }
        # Upload same batch twice -> only 1 row stored; 2nd upload acknowledged as duplicate
        st1, _, b1 = self.client.ingest_batch(self.cloud_cfg.ingest_endpoint, secret, [batch_item])
        st2, _, b2 = self.client.ingest_batch(self.cloud_cfg.ingest_endpoint, secret, [batch_item])
        self.assertEqual(st1, 200)
        self.assertEqual(st2, 200)
        self.assertEqual(b1["duplicate_keys"], [])
        self.assertEqual(b2["duplicate_keys"], ["dup-batch-key-0001"])
        self.assertEqual(len(self.server.telemetry_rows), 1)

        # Simulated incident & sensitive field payloads MUST be rejected server-side
        sim_and_sensitive = [
            {
                "idempotency_key": "sim-incident-0001",
                "payload_type": "INCIDENT",
                "payload": {
                    "data": {
                        "id": "SIM-9999",
                        "is_simulated": True,
                        "verification_status": "SIMULATED",
                        "title": "SIMULATED FAILURE",
                    }
                },
            },
            {
                "idempotency_key": "sensitive-item-0001",
                "payload_type": "TELEMETRY_BATCH",
                "payload": {
                    "data": {
                        "window_start": now - 60,
                        "window_end": now,
                        "sample_count": 10,
                        "password": "leaked-password",
                    }
                },
            },
        ]
        st3, _, b3 = self.client.ingest_batch(self.cloud_cfg.ingest_endpoint, secret, sim_and_sensitive)
        self.assertEqual(st3, 200)
        self.assertEqual(b3["acknowledged_keys"], [])
        reasons = {r["idempotency_key"]: r["reason"] for r in b3["rejected"]}
        self.assertEqual(reasons["sim-incident-0001"], "SIMULATED_DATA_REJECTED")
        self.assertIn("SENSITIVE_FIELD_REJECTED", reasons["sensitive-item-0001"])

    def test_rate_limiting_and_payload_size_limit(self):
        self.server.rate_limit_per_min = 2
        self.server.max_payload_bytes = 512
        agent, _, _ = self._pair_agent("owner-rl", enabled=True)
        secret = self.cred_store.load()["device_secret"]

        # Oversized payload -> 413
        big_item = [{"idempotency_key": "big-key-0001", "payload_type": "EVENT", "payload": {"pad": "x" * 1000}}]
        st_big, _, _ = self.client.ingest_batch(self.cloud_cfg.ingest_endpoint, secret, big_item)
        self.assertEqual(st_big, 413)

        # Exceed rate limit -> 429 with Retry-After, worker backs off cleanly
        small = [{"idempotency_key": "rl-key-0001", "payload_type": "EVENT", "payload": {"data": {"timestamp": time.time()}}}]
        self.client.ingest_batch(self.cloud_cfg.ingest_endpoint, secret, small)
        self.client.ingest_batch(self.cloud_cfg.ingest_endpoint, secret, small)
        st_rl, hdrs, _ = self.client.ingest_batch(self.cloud_cfg.ingest_endpoint, secret, small)
        self.assertEqual(st_rl, 429)
        self.assertEqual(hdrs.get("retry-after"), "30")

    def test_offline_recovery_exponential_backoff_and_5min_incident_snapshot_sync(self):
        agent, _, summary = self._pair_agent("owner-offline", enabled=True)
        dev_id = agent.identity_manager.load_or_create()["device_id"]
        sync_buf = OfflineSyncBuffer(dev_id, db_path=self.db_path)

        now = time.time()
        # Buffer a 1-minute aggregated telemetry batch + a real 5-minute incident snapshot while offline
        sync_buf.enqueue_telemetry_batch(
            [
                {"timestamp": now - 60, "cpu_percent": 30.0, "memory_percent": 50.0, "disk_percent": 40.0, "net_sent": 100, "net_recv": 200},
                {"timestamp": now - 1, "cpu_percent": 50.0, "memory_percent": 55.0, "disk_percent": 40.0, "net_sent": 200, "net_recv": 300},
            ],
            timestamp=now,
        )
        sync_buf.enqueue_incident(
            {
                "id": "INC-20261210-110000-BEEF",
                "timestamp": now,
                "title": "SUSPECTED SUSTAINED CPU ANOMALY (91.0%)",
                "severity": "WARN",
                "category": "RESOURCE",
                "summary": "Sustained CPU anomaly recorded offline.",
                "is_simulated": False,
                "verification_status": "SUSPECTED",
                "classification": "RESOURCE_ANOMALY",
                "incident_type": "SUSTAINED_CPU_ANOMALY",
                "metrics_snapshot": {
                    "window_seconds": 300,
                    "sample_count": 2,
                    "cpu_peak": 91.0,
                    "memory_peak": 55.0,
                    "disk_peak": 40.0,
                    "history": [{"offset_seconds": -300, "cpu_percent": 30.0}, {"offset_seconds": 0, "cpu_percent": 91.0}],
                },
                "timeline": [{"timestamp": "11:00:00", "offset": 0, "category": "RESOURCE", "event": "Sustained CPU", "severity": "WARN"}],
            }
        )

        # Simulate internet outage -> exponential backoff (5s, then 10s), zero data loss
        self.server.offline = True
        r1 = agent.sync_worker.sync_once(now_ts=now + 1)
        self.assertEqual(r1["status"], "OFFLINE_RETRY")
        self.assertEqual(r1["backoff_seconds"], 5.0)
        self.assertEqual(r1["retried"], 2)

        # Calling again before backoff elapses -> IDLE (respects next_retry_at)
        r_wait = agent.sync_worker.sync_once(now_ts=now + 3)
        self.assertEqual(r_wait["status"], "IDLE")

        # Second failure after 5s -> backoff doubles to 10s
        r2 = agent.sync_worker.sync_once(now_ts=now + 7)
        self.assertEqual(r2["status"], "OFFLINE_RETRY")
        self.assertEqual(r2["backoff_seconds"], 10.0)

        # Connectivity restored -> both telemetry batch and 5-minute incident snapshot upload & clear queue!
        self.server.offline = False
        r_recover = agent.sync_worker.sync_once(now_ts=now + 20)
        self.assertEqual(r_recover["status"], "OK")
        self.assertEqual(r_recover["acknowledged"], 2)
        self.assertEqual(database.get_sync_queue_stats(db_path=self.db_path)["total"], 0)
        self.assertEqual(len(self.server.telemetry_rows), 1)
        self.assertEqual(len(self.server.incident_rows), 1)
        inc_uuid = next(iter(self.server.incident_rows.values()))["id"]
        self.assertEqual(self.server.snapshot_rows[inc_uuid]["window_seconds"], 300)
        self.assertEqual(len(self.server.snapshot_rows[inc_uuid]["history"]), 2)


if __name__ == "__main__":
    unittest.main()
