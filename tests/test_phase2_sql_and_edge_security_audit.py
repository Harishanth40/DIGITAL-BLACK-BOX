"""
Phase 2 Pre-Deployment Database Security, RLS, Grants, & Edge Function Audit Tests.
Verifies all 10 pre-deployment security audit invariants across SQL migrations,
Edge Functions, Python modules, .env.example, and .gitignore.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestPhase2SqlAndSecurityAudit(unittest.TestCase):
    def _read(self, *parts):
        with open(os.path.join(ROOT, *parts), "r", encoding="utf-8") as fh:
            return fh.read()

    @staticmethod
    def _strip_sql_comments(sql):
        return "\n".join(
            line for line in sql.splitlines() if not line.strip().startswith("--")
        )

    def test_schema_migration_defines_all_tables_composite_fks_and_retention(self):
        sql = self._strip_sql_comments(
            self._read("supabase", "migrations", "202612100001_phase2_schema.sql")
        )
        required_tables = [
            "public.profiles",
            "public.devices",
            "public.pairing_codes",
            "public.device_credentials",
            "public.telemetry_batches",
            "public.incidents",
            "public.incident_events",
            "public.incident_snapshots",
            "public.ingest_rate_limits",
            "public.pairing_rate_limits",
        ]
        for tbl in required_tables:
            self.assertIn(f"CREATE TABLE IF NOT EXISTS {tbl}", sql)

        # Item 3: Composite foreign-key constraints across all related tables
        self.assertIn("CONSTRAINT uq_devices_id_owner UNIQUE (id, owner_id)", sql)
        self.assertIn("CONSTRAINT uq_incidents_id_device_owner UNIQUE (id, device_id, owner_id)", sql)
        self.assertIn("FOREIGN KEY (target_device_id, owner_id)", sql)
        self.assertIn("CONSTRAINT fk_device_credentials_device_owner", sql)
        self.assertIn("CONSTRAINT fk_telemetry_batches_device_owner", sql)
        self.assertIn("CONSTRAINT fk_incidents_device_owner", sql)
        self.assertIn("CONSTRAINT fk_incident_events_incident_device_owner", sql)
        self.assertIn("CONSTRAINT fk_incident_snapshots_incident_device_owner", sql)
        self.assertIn("REFERENCES public.incidents (id, device_id, owner_id)", sql)

        # Item 4: Replace timezone('utc', now()) with now() & timezone-safe buckets
        self.assertNotIn("timezone('utc', now())", sql.lower())
        self.assertIn("pg_catalog.now()", sql)
        self.assertIn("pg_catalog.date_trunc('minute', pg_catalog.now(), 'UTC')", sql)

        # Item 7: Bounded incident & snapshot retention (age + per-device cap)
        self.assertIn("incident_retention_days INTEGER NOT NULL DEFAULT 90", sql)
        self.assertIn("max_incidents_per_device INTEGER NOT NULL DEFAULT 250", sql)
        self.assertIn("purged_incidents", sql)
        self.assertIn("pg_catalog.row_number() OVER", sql)

        # Item 8: Database-level trigger prevents revoked device reactivation
        self.assertIn("prevent_revoked_device_reactivation", sql)
        self.assertIn("trg_devices_prevent_reactivation", sql)

        # Item 9: Atomic RPCs for pairing, rate limiting, rotation, and incident ingestion
        for fn in (
            "public.check_and_increment_ingest_rate_limit",
            "public.check_and_increment_pairing_rate_limit",
            "public.atomic_pair_device",
            "public.atomic_rotate_device_credential",
            "public.ingest_incident_atomic",
            "public.purge_expired_cloud_telemetry",
        ):
            self.assertIn(f"CREATE OR REPLACE FUNCTION {fn}", sql)

        # Item 10: Single-transaction safety on a fresh Supabase project
        self.assertNotIn("CONCURRENTLY", sql.upper())
        self.assertNotIn("CREATE EXTENSION", sql.upper())
        self.assertEqual(sql.count("$$") % 2, 0)

    def test_security_definer_functions_use_empty_search_path(self):
        sql = self._strip_sql_comments(
            self._read("supabase", "migrations", "202612100001_phase2_schema.sql")
        )
        # No function may use SET search_path = public
        self.assertNotRegex(sql, r"SET\s+search_path\s*=\s*public")

        fn_defs = re.findall(r"CREATE OR REPLACE FUNCTION\s+([a-zA-Z0-9_.]+)", sql)
        empty_sp_count = len(re.findall(r"SET\s+search_path\s*=\s*''", sql))
        self.assertGreaterEqual(len(fn_defs), 9)
        self.assertEqual(
            empty_sp_count,
            len(fn_defs),
            "Every function in migration 1 must declare SET search_path = ''",
        )

    def test_rls_targeted_revokes_least_privilege_service_role_and_no_device_status_update(self):
        rls = self._strip_sql_comments(
            self._read("supabase", "migrations", "202612100002_phase2_rls_and_grants.sql")
        )
        all_tables = [
            "public.profiles",
            "public.devices",
            "public.pairing_codes",
            "public.device_credentials",
            "public.telemetry_batches",
            "public.incidents",
            "public.incident_events",
            "public.incident_snapshots",
            "public.ingest_rate_limits",
            "public.pairing_rate_limits",
        ]
        for tbl in all_tables:
            self.assertRegex(rls, rf"ALTER TABLE {re.escape(tbl)}\s+ENABLE ROW LEVEL SECURITY;")
            self.assertRegex(rls, rf"ALTER TABLE {re.escape(tbl)}\s+FORCE ROW LEVEL SECURITY;")
            self.assertRegex(
                rls,
                rf"REVOKE ALL ON TABLE {re.escape(tbl)}\s+FROM PUBLIC, anon, authenticated, service_role;",
            )

        # Item 6: No schema-wide revocations (targeted per-object revokes only)
        self.assertNotIn("ALL TABLES IN SCHEMA", rls.upper())
        self.assertNotIn("ALL FUNCTIONS IN SCHEMA", rls.upper())

        # Zero anonymous privileges
        self.assertNotIn("TO anon;", rls)

        # Item 1: Explicit least-privilege service_role table grants (no DELETE on devices/credentials/incidents)
        for tbl in (
            "public.profiles",
            "public.devices",
            "public.pairing_codes",
            "public.device_credentials",
            "public.telemetry_batches",
            "public.incidents",
            "public.incident_events",
            "public.incident_snapshots",
        ):
            self.assertRegex(rls, rf"ON TABLE {re.escape(tbl)} TO service_role;")
        self.assertNotRegex(rls, r"DELETE.*ON TABLE public\.devices TO service_role")
        self.assertNotRegex(rls, r"DELETE.*ON TABLE public\.device_credentials TO service_role")
        self.assertNotRegex(rls, r"ON TABLE public\.ingest_rate_limits TO service_role")
        self.assertNotRegex(rls, r"ON TABLE public\.pairing_rate_limits TO service_role")

        # Trigger functions must NOT be granted EXECUTE to service_role/authenticated/anon
        self.assertNotIn("GRANT EXECUTE ON FUNCTION public.set_updated_at_utc", rls)
        self.assertNotIn("GRANT EXECUTE ON FUNCTION public.handle_new_auth_user", rls)
        self.assertNotIn("GRANT EXECUTE ON FUNCTION public.prevent_revoked_device_reactivation", rls)

        # Item 2 & 8: Authenticated users CANNOT update devices.status or devices.revoked_at
        dev_auth_grant = re.search(
            r"GRANT\s+SELECT,\s*UPDATE\s*\(([^)]+)\)\s*ON TABLE public\.devices TO authenticated;",
            rls,
        )
        self.assertIsNotNone(dev_auth_grant)
        granted_cols = {c.strip() for c in dev_auth_grant.group(1).split(",")}
        self.assertNotIn("status", granted_cols)
        self.assertNotIn("revoked_at", granted_cols)
        self.assertEqual(granted_cols, {"label", "updated_at"})

        # RLS update policy on devices blocks mutating REVOKED devices
        self.assertIn("USING (owner_id = auth.uid() AND status = 'ACTIVE')", rls)
        self.assertIn("WITH CHECK (owner_id = auth.uid() AND status = 'ACTIVE')", rls)

        # Secret/code hashes are excluded from authenticated grants
        auth_grants_only = rls.split("GRANT USAGE ON SCHEMA public TO authenticated;")[1]
        self.assertNotIn("secret_hash", auth_grants_only)
        self.assertNotIn("code_hash", auth_grants_only)

    def test_edge_functions_use_atomic_rpcs_pairing_rate_limit_and_block_revoked_reactivation(self):
        pair_ts = self._read("supabase", "functions", "pair-device", "index.ts")
        manage_ts = self._read("supabase", "functions", "device-manage", "index.ts")
        ingest_ts = self._read("supabase", "functions", "ingest-telemetry", "index.ts")

        # pair-device: rate limited + atomic_pair_device RPC + 403 on revoked reactivation
        self.assertIn("check_and_increment_pairing_rate_limit", pair_ts)
        self.assertIn("atomic_pair_device", pair_ts)
        self.assertIn("REVOKED_DEVICE_CANNOT_BE_REACTIVATED", pair_ts)

        # device-manage: rejects REVOKED devices on rotation & target pairing; uses atomic_rotate_device_credential
        self.assertIn("atomic_rotate_device_credential", manage_ts)
        self.assertIn('device.status === "REVOKED"', manage_ts)
        self.assertIn("incident_retention_days", manage_ts)

        # ingest-telemetry: uses atomic idempotent incident RPC
        self.assertIn("ingest_incident_atomic", ingest_ts)
        self.assertIn("check_and_increment_ingest_rate_limit", ingest_ts)

    def test_no_service_role_key_exposed_in_web_agent_or_static_assets(self):
        forbidden = "SUPABASE_SERVICE_ROLE_KEY"
        scan_dirs = [
            os.path.join(ROOT, "agent"),
            os.path.join(ROOT, "cloud"),
            os.path.join(ROOT, "templates"),
            os.path.join(ROOT, "static"),
        ]
        scan_files = [
            os.path.join(ROOT, "app.py"),
            os.path.join(ROOT, "database.py"),
            os.path.join(ROOT, "analyzer.py"),
            os.path.join(ROOT, "monitor.py"),
            os.path.join(ROOT, ".env.example"),
        ]
        for d in scan_dirs:
            for dirpath, _, filenames in os.walk(d):
                for fn in filenames:
                    if fn.endswith((".py", ".html", ".js", ".css")):
                        scan_files.append(os.path.join(dirpath, fn))

        for path in scan_files:
            with open(path, "r", encoding="utf-8") as fh:
                content = fh.read()
            self.assertNotIn(forbidden, content, f"Forbidden secret key reference in {path}")

    def test_env_example_and_gitignore_hygiene(self):
        env_example = self._read(".env.example")
        self.assertIn("SUPABASE_URL=", env_example)
        self.assertIn("SUPABASE_PUBLISHABLE_KEY=", env_example)
        self.assertIn("BLACKBOX_CLOUD_SYNC_ENABLED=0", env_example)
        self.assertNotIn("eyJhbGciOi", env_example)

        gitignore = self._read(".gitignore")
        for expected in (".env", "!.env.example", "data/", "*.db", "device_credentials.json"):
            self.assertIn(expected, gitignore)


if __name__ == "__main__":
    unittest.main()
