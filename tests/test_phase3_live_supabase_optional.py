"""
Optional LIVE Supabase Cloud Security & Multi-Account Isolation Tests (Phase 3).

SKIPPED BY DEFAULT so standard test runs never touch your hosted Supabase project.
Does NOT overwrite `.env` or modify `data/device_credentials.json`.
Uses ONLY disposable test device identities stored in a temporary directory.

Run explicitly in PowerShell when ready to verify live cloud security:

    $env:RUN_LIVE_SUPABASE_TESTS = "1"
    # Optional: set two authorized test accounts for cross-account & disposable-device verification
    # $env:LIVE_TEST_EMAIL_A = "account-a@example.com"
    # $env:LIVE_TEST_PASSWORD_A = "..."
    # $env:LIVE_TEST_EMAIL_B = "account-b@example.com"
    # $env:LIVE_TEST_PASSWORD_B = "..."
    python -m unittest tests.test_phase3_live_supabase_optional -v
"""

import os
import tempfile
import time
import unittest
import uuid

from agent.credentials import DeviceCredentialStore
from cloud.config import CloudConfig
from cloud.supabase_client import SupabaseClient, SupabaseError

RUN_LIVE = os.environ.get("RUN_LIVE_SUPABASE_TESTS", "0").strip() == "1"


@unittest.skipUnless(
    RUN_LIVE,
    "Live Supabase Phase 3 integration tests are skipped by default (set RUN_LIVE_SUPABASE_TESTS=1 to run).",
)
class TestPhase3LiveSupabaseSecurity(unittest.TestCase):
    def setUp(self):
        self.cfg = CloudConfig.from_env(load_dotenv=True)
        if not self.cfg.is_configured:
            self.skipTest("SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY must be set in .env.")
        self.client = SupabaseClient(self.cfg)

    def test_live_unauthorized_device_management_and_ingestion_rejected(self):
        # device-manage without valid user JWT must be rejected (401)
        with self.assertRaises(SupabaseError) as ctx:
            self.client.create_pairing_code(access_token="invalid.jwt.token", label="Unauthorized")
        self.assertEqual(ctx.exception.status_code, 401)

        # ingest-telemetry with forged key must be rejected (401)
        status, _, _ = self.client.ingest_batch(
            self.cfg.ingest_endpoint,
            "dbb_live_forged_key_000000000000",
            [{"idempotency_key": "unauth-live-0001", "payload_type": "EVENT", "payload": {}}],
        )
        self.assertEqual(status, 401)

    def test_live_two_account_isolation_and_disposable_device_rotation_revocation(self):
        email_a = os.environ.get("LIVE_TEST_EMAIL_A", "").strip()
        pass_a = os.environ.get("LIVE_TEST_PASSWORD_A", "")
        email_b = os.environ.get("LIVE_TEST_EMAIL_B", "").strip()
        pass_b = os.environ.get("LIVE_TEST_PASSWORD_B", "")
        if not (email_a and pass_a and email_b and pass_b):
            self.skipTest(
                "Set LIVE_TEST_EMAIL_A/PASSWORD_A and LIVE_TEST_EMAIL_B/PASSWORD_B to run live two-account verification."
            )

        sess_a = self.client.sign_in_with_password(email_a, pass_a)
        sess_b = self.client.sign_in_with_password(email_b, pass_b)
        tok_a = sess_a["access_token"]
        tok_b = sess_b["access_token"]

        with tempfile.TemporaryDirectory() as tmpdir:
            disposable_agent_id = f"bb-disposable-test-{uuid.uuid4().hex[:12]}"
            cred_store = DeviceCredentialStore(os.path.join(tmpdir, "disposable_creds.json"))

            # 1. Account A creates a single-use pairing code & pairs a disposable device
            pc = self.client.create_pairing_code(tok_a, label="Disposable-Audit-Node", ttl_minutes=5)
            paired = self.client.pair_device(
                pairing_code=pc["pairing_code"],
                identity={
                    "device_id": disposable_agent_id,
                    "hostname_hash": "0000000000000000",
                    "os_family": "TestOS",
                    "os_release": "1.0",
                    "architecture": "x86_64",
                    "cpu_count": 2,
                },
                label="Disposable-Audit-Node",
            )
            cred_store.save(paired)
            dev_uuid = paired["device_uuid"]
            old_secret = paired["device_secret"]

            try:
                # 2. Cross-account isolation: Account B CANNOT view, rename, rotate, or revoke Account A's device
                self.assertIsNone(self.client.get_device(tok_b, dev_uuid))
                self.assertIsNone(self.client.rename_device(tok_b, dev_uuid, "Hijacked"))
                with self.assertRaises(SupabaseError) as rot_b:
                    self.client.rotate_device_credentials(tok_b, dev_uuid)
                self.assertEqual(rot_b.exception.status_code, 404)
                with self.assertRaises(SupabaseError) as rev_b:
                    self.client.revoke_device(tok_b, dev_uuid)
                self.assertEqual(rev_b.exception.status_code, 404)

                # 3. Rotate credentials on disposable device -> old key rejected (401), new key works (200)
                rot = self.client.rotate_device_credentials(tok_a, dev_uuid, mode="direct")
                new_secret = rot["device_secret"]
                self.assertNotEqual(old_secret, new_secret)

                now = time.time()
                sample_item = [
                    {
                        "idempotency_key": f"live-disposable-{uuid.uuid4().hex[:12]}",
                        "payload_type": "TELEMETRY_BATCH",
                        "payload": {
                            "data": {
                                "window_start": now - 60,
                                "window_end": now,
                                "sample_count": 60,
                                "cpu_avg": 12.5, "cpu_max": 18.0,
                                "memory_avg": 40.0, "memory_max": 42.0,
                                "disk_avg": 50.0, "disk_max": 50.0,
                                "net_sent_bytes": 100, "net_recv_bytes": 200,
                            }
                        },
                    }
                ]
                st_old, _, _ = self.client.ingest_batch(self.cfg.ingest_endpoint, old_secret, sample_item)
                self.assertEqual(st_old, 401)

                st_new, _, body_new = self.client.ingest_batch(self.cfg.ingest_endpoint, new_secret, sample_item)
                self.assertEqual(st_new, 200)
                self.assertEqual(len(body_new.get("acknowledged_keys", [])), 1)
                self.assertEqual(self.client.list_telemetry_batches(tok_b, device_id=dev_uuid), [])
            finally:
                # 4. Always revoke the disposable test device & verify ingestion/rename blocked
                self.client.revoke_device(tok_a, dev_uuid, reason="Automated audit cleanup")

            st_after_rev, _, _ = self.client.ingest_batch(
                self.cfg.ingest_endpoint, new_secret, [{"idempotency_key": "after-revoke-001", "payload_type": "EVENT", "payload": {"data": {"timestamp": time.time()}}}]
            )
            self.assertIn(st_after_rev, (401, 403))
            self.assertIsNone(self.client.rename_device(tok_a, dev_uuid, "AfterRevoke"))
            self.client.sign_out(tok_a)
            self.client.sign_out(tok_b)


if __name__ == "__main__":
    unittest.main()
