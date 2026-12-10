"""
Optional LIVE Supabase Cloud Integration Tests.

SKIPPED BY DEFAULT so normal automated test runs never touch your hosted Supabase project.
Run explicitly AFTER applying SQL migrations, deploying Edge Functions, and configuring `.env`:

    $env:RUN_LIVE_SUPABASE_TESTS = "1"
    python -m unittest tests.test_phase2_live_supabase_optional -v
"""

import os
import unittest

from cloud.config import CloudConfig
from cloud.supabase_client import SupabaseClient, SupabaseError

RUN_LIVE = os.environ.get("RUN_LIVE_SUPABASE_TESTS", "0").strip() == "1"


@unittest.skipUnless(
    RUN_LIVE,
    "Live Supabase cloud integration tests are skipped by default (set RUN_LIVE_SUPABASE_TESTS=1 to execute).",
)
class TestLiveSupabaseIntegration(unittest.TestCase):
    def setUp(self):
        self.cfg = CloudConfig.from_env(load_dotenv=True)
        if not self.cfg.is_configured:
            self.skipTest("SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY must be configured in .env.")
        self.client = SupabaseClient(self.cfg)

    def test_live_anonymous_access_to_customer_tables_is_blocked(self):
        # Attempting to query customer tables without a user JWT must fail (401/403)
        for table in ("devices", "incidents", "telemetry_batches", "device_credentials"):
            with self.assertRaises(SupabaseError) as ctx:
                self.client._request_json(
                    "GET",
                    f"{self.cfg.supabase_url}/rest/v1/{table}?select=id&limit=1",
                )
            self.assertIn(ctx.exception.status_code, (401, 403))

    def test_live_ingest_rejects_invalid_device_credential(self):
        status, _, _ = self.client.ingest_batch(
            self.cfg.ingest_endpoint,
            "dbb_live_invalid_test_credential_000000",
            [{"idempotency_key": "live-auth-check-0001", "payload_type": "EVENT", "payload": {}}],
        )
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
