# DIGITAL BLACK BOX (Digital Forensics & Cloud SaaS Incident Reconstruction System)

> **"An investigator opening a digital black box after a system failure."**

`DIGITAL BLACK BOX` is a flight-recorder-inspired digital forensics workstation and multi-tenant SaaS telemetry platform. It combines a local-first standalone Python monitoring agent (`agent/`) and dark forensic workstation (`app.py`) with optional Supabase Free-tier cloud authentication, RLS-isolated multi-tenant storage, single-use device pairing, revocable device credentials, and offline-first synchronization.

---

## Architecture Overview (Phase 1 Local + Phases 2–4 Cloud SaaS)

```text
┌──────────────────────────────────────────────┐       ┌────────────────────────────────────────────────┐
│ Standalone Monitoring Agent (agent/)         │       │ Forensic Workstation & Cloud Portal (app.py)   │
│ python -m agent                              │       │ python app.py  (127.0.0.1:5000, debug=off)     │
│                                              │       │                                                │
│ • Persistent unique device ID (bb-<uuid4>)   │       │ • Local Dark Forensic UI & Time Machine (/)    │
│ • Real psutil collector (no PII/credentials) │       │ • Supabase Auth (/auth/register, login, reset) │
│ • Rolling 5-min persisted SQLite buffer      │       │ • Protected Cloud Console (/cloud)             │
│ • Sustained anomalies (SUSPECTED)            │       │ • Pairing code, revoke, rotate, & retention UI │
│ • Watched process exits (OBSERVED)           │       │ • Isolated Simulation Mode (never synced)      │
│ • Unexpected reboots (CONFIRMED)             │       └───────────────────────┬────────────────────────┘
│ • Offline sync worker (disabled by default)  │                               │ User JWT (RLS enforced)
└──────────┬───────────────────────┬───────────┘                               ▼
           │ SQLite WAL (local)    │ X-BlackBox-Device-Key      ┌───────────────────────────────────────┐
           ▼                       └───────────────────────────►│ Supabase Cloud (Mumbai Free Project)  │
      blackbox.db                                               │ • Auth + PostgreSQL + Strict RLS      │
                                                                │ • Edge Functions:                     │
                                                                │   - device-manage (User JWT)          │
                                                                │   - pair-device (Single-use code)     │
                                                                │   - ingest-telemetry (Device key)     │
                                                                └───────────────────────────────────────┘
```

---

- **Multi-Device Cloud Monitoring Dashboard (Phase 3)**:
  - Responsive dark forensic sidebar console across **Fleet Overview** (`/cloud`), **Devices** (`/cloud/devices`), **Device Detail** (`/cloud/devices/<id>`), **Live Monitoring** (`/cloud/monitoring`), **Incidents** (`/cloud/incidents`), **Settings & Storage** (`/cloud/settings`), and **Account** (`/cloud/account`).
  - Separates **Device Registration Status** (`ACTIVE` / `REVOKED`) from **Live Connectivity Status** (`ONLINE` ≤3m, `DEGRADED` 3–10m, `OFFLINE` >10m, `AWAITING SYNC`, `REVOKED`).
  - Interactive forensic Canvas charts for CPU, RAM, Disk, and Network throughput (`1H`, `24H`, `7D`, `RETENTION`), user local timezone rendering, `FRESH` / `HISTORICAL` / `UNAVAILABLE` telemetry badges, paginated indexed queries, 60-second visibility-aware auto-refresh, and zero fabricated metrics.
  - **Cadence & Aggregation Fix**: Two-pass cached process scanning (`agent/collector.py` background scanner), OS advisory single-instance vault lock (`agent/instance_lock.py`), and clock-aligned 60-second bucketing (`agent/aggregator.py`) with offline SQLite rehydration preserve true ~1 Hz local sampling (~60 samples/minute) without overlapping batches or discarded offline data.

- **Cloud Incident Reconstruction & Time Machine (Phase 4)**:
  - Protected individual cloud incident investigation pages (`/cloud/incidents/<incident_id>`) backed by RLS-enforced Supabase snapshot, event, and device queries while blocking simulated incidents from ever appearing as real cloud incidents.
  - Interactive **Five-Minute Cloud Time Machine** with timeline scrubbing, visual coverage/missing-window track, play/pause, forward/backward stepping (`±1s`, `±10s`, `START`, `T-0s`), playback speed (`0.5x`–`10x`), synchronized historical CPU/RAM/Disk/Network Canvas charts, and per-offset process metrics — never fabricating missing telemetry.
  - **Deterministic Forensic Analysis** (`cloud/reconstruction.py`) separating confirmed/observed facts, chronological evidence correlations, non-definitive suspected contributing factors, explicit analysis limitations, and an **interactive SVG Event Relationship Map** with node inspection, zoom, and jump-to-offset controls.
  - **Downloadable JSON & Vector PDF Forensic Reports** (`cloud/reports.py`, `/api/cloud/incidents/<id>/report.json` & `.pdf`) built with pure Python stdlib (zero paid APIs or external binary engines) with vector telemetry graphs, missing-window shading, and recursive credential/secret scrubbing.
  - Enhanced **Incident Management** (`/cloud/incidents`) with search, severity, verification tier, classification, device, and date-range filters, plus fixed `HTTPError` response cleanup (zero `ResourceWarning`s), CSRF rotation on login, and hardened untrusted telemetry escaping.

---

```text
digital_black_box/
├── agent/
│   ├── config.py             # Sampling, rolling buffer, thresholds, & cloud sync config (off by default)
│   ├── identity.py           # Persistent unique device ID & hashed hostname metadata
│   ├── collector.py          # Privacy-safe psutil collector with cached two-pass background process scan
│   ├── aggregator.py         # Clock-aligned 60-second non-overlapping bucket aggregator
│   ├── instance_lock.py      # OS advisory single-instance lock preventing concurrent agent collisions
│   ├── buffer.py             # Rolling 5-minute in-memory + SQLite telemetry buffer
│   ├── detector.py           # SUSPECTED anomalies, OBSERVED process exits, CONFIRMED reboots
│   ├── credentials.py        # Secure local device credential storage (gitignored)
│   ├── sync_buffer.py        # Local SQLite offline outbox with sensitive-field sanitization
│   ├── sync_worker.py        # Batching, exponential backoff, & ack-based queue removal worker
│   └── runner.py             # Standalone CLI (`python -m agent`, `pair`, `sync-once`, `credentials-status`)
├── cloud/
│   ├── config.py             # python-dotenv loader & publishable-key-only CloudConfig
│   ├── dashboard.py          # Pure fleet analytics, connectivity/freshness classification, & downsampling
│   ├── reconstruction.py     # Phase 4 5-min Cloud Time Machine, missing-window audit, & deterministic analysis
│   ├── reports.py            # Phase 4 sanitized JSON & pure-Python vector PDF 1.4 forensic report generator
│   ├── supabase_client.py    # Zero-dependency Supabase Auth, RLS PostgREST, & Edge Function client
│   └── web.py                # Flask Blueprint for Auth pages, CSRF, `/cloud/*`, & protected report endpoints
├── supabase/
│   ├── config.toml           # Edge Function JWT verification configuration
│   ├── migrations/
│   │   ├── 202612100001_phase2_schema.sql         # 8 customer tables + rate limits + atomic RPCs
│   │   └── 202612100002_phase2_rls_and_grants.sql # FORCE RLS, zero anon access, least-privilege grants
│   └── functions/
│       ├── _shared/security.ts        # SHA-256 hashing, size/timestamp checks, simulated/PII blockers
│       ├── device-manage/index.ts     # Pairing codes, revoke, rotate, & retention (User JWT)
│       ├── pair-device/index.ts       # Single-use pairing code exchange -> revocable device key
│       └── ingest-telemetry/index.ts  # Rate-limited, idempotent authenticated device ingestion
├── templates/                # Local forensic workstation + dark forensic Auth & Cloud pages
├── static/                   # CSS & JS modules (Local Forensic UI + Phase 3 Cloud Dashboard & Canvas Charts)
├── tests/                    # Phases 1–4 offline/mocked (53 tests) + 5 opt-in live Supabase tests
├── .env.example              # Safe configuration template (no secrets)
├── app.py                    # Flask server (`127.0.0.1:5000`, `debug=False`)
├── database.py               # SQLite WAL vault & offline sync queue
├── analyzer.py               # Time Machine reconstruction & forensic report engine
└── monitor.py                # Isolated simulated incident generator (never touches real telemetry/sync)
```

---

## Quick Start — Local Mode (Windows PowerShell, No Cloud Needed)

Local monitoring and the forensic workstation work 100% offline with zero Supabase configuration.

```powershell
# 1. Navigate to the project folder
cd "c:\Users\hari4\OneDrive\Documents\java programs\digital_black_box"

# 2. Create and activate a Python virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install free, open-source Python dependencies
pip install -r requirements.txt

# 4. Terminal 1 — Start the standalone monitoring agent (cloud sync is OFF by default)
python -m agent --interval 1.0 --buffer-window 300 --dedup-window 300
# Optional: monitor specific processes for observed termination
# python -m agent --watch-process postgres.exe --watch-process nginx

# 5. Terminal 2 — Start the Flask Forensic Workstation
.\.venv\Scripts\Activate.ps1
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

---

## Phase 2 Cloud Setup — Supabase Free Project (Windows PowerShell)

Follow these manual steps to connect your hosted Supabase project (**Digital Black Box**, Mumbai / `ap-south-1`). Nothing is deployed automatically until you run these steps yourself.

### Step 1: Configure `.env` Locally

```powershell
# Copy the safe template to .env (excluded from Git)
Copy-Item .env.example .env

# Generate a random 64-character Flask session secret
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
```

Open `.env` in your editor and fill in ONLY:
1. `SUPABASE_URL` — From **Supabase Dashboard → Project Settings → API → Project URL** (`https://<project-ref>.supabase.co`)
2. `SUPABASE_PUBLISHABLE_KEY` — From **Supabase Dashboard → Project Settings → API → Publishable / anon public key**
3. `FLASK_SECRET_KEY` — Paste the 64-character hex string you just generated.

> **Security Note:** Never put `SUPABASE_SERVICE_ROLE_KEY` or your database password in `.env`, frontend JavaScript, or the distributed Python agent. Supabase automatically injects `SUPABASE_SERVICE_ROLE_KEY` inside hosted Edge Functions only.

### Step 2: Configure Supabase Auth URLs

In **Supabase Dashboard → Authentication → URL Configuration**:
- **Site URL**: `http://127.0.0.1:5000`
- **Additional Redirect URLs**: Add `http://127.0.0.1:5000/auth/callback`
- Ensure **Confirm email** is enabled under **Authentication → Providers → Email**.

### Step 3: Run the SQL Migrations

You can run the two migrations using either the Supabase Dashboard (simplest) or the Supabase CLI.

#### Option A — Supabase Dashboard SQL Editor (No CLI Required)
1. Open **Supabase Dashboard → SQL Editor → New query**.
2. Paste the full contents of `supabase/migrations/202612100001_phase2_schema.sql` and click **Run**.
3. Open a second query, paste `supabase/migrations/202612100002_phase2_rls_and_grants.sql`, and click **Run**.

#### Option B — Supabase CLI (PowerShell)
```powershell
# Install Supabase CLI (via Scoop or npm if not already installed)
# scoop bucket add supabase https://github.com/supabase/scoop-bucket.git
# scoop install supabase

# Authenticate and link your Mumbai project (replace YOUR_PROJECT_REF)
supabase login
supabase link --project-ref YOUR_PROJECT_REF

# Review and push version-controlled SQL migrations
supabase db push
```

### Step 4: Deploy the Supabase Edge Functions

```powershell
# Deploy all three Edge Functions using config.toml JWT rules
supabase functions deploy device-manage
supabase functions deploy pair-device --no-verify-jwt
supabase functions deploy ingest-telemetry --no-verify-jwt
```

### Step 5: Register an Account, Pair Your Workstation, and Enable Sync

1. Start the Flask workstation:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   python app.py
   ```
2. Navigate to `http://127.0.0.1:5000/auth/register`, create your account, and click the Supabase verification link sent to your email.
3. Sign in at `http://127.0.0.1:5000/auth/login` to open the protected **Cloud Console** (`/cloud`).
4. Click **`[ GENERATE PAIRING CODE ]`** to generate a 10-minute, single-use pairing code.
5. On your workstation PowerShell terminal, pair the standalone agent:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   python -m agent pair --code XXXX-XXXX-XXXX --label "Primary-Workstation"
   ```
   Verify redacted credential status (the raw secret is never printed):
   ```powershell
   python -m agent credentials-status
   ```
6. Explicitly enable cloud synchronization (disabled by default):
   - Either set `BLACKBOX_CLOUD_SYNC_ENABLED=1` in `.env`, **or** pass `--enable-cloud-sync`:
   ```powershell
   python -m agent --enable-cloud-sync
   ```
   - Aggregated telemetry batches upload approximately once per minute (`BLACKBOX_SYNC_BATCH_INTERVAL=60`) while full 5-minute pre-incident snapshots are preserved and uploaded for real incidents only.

### Step 6: Cloud Verification Steps

1. **Verify Cloud Dashboard**: Refresh `http://127.0.0.1:5000/cloud` — confirm your paired workstation appears under **Registered Cloud Devices** and ~1-minute telemetry batches appear under **Recent Aggregated Telemetry**.
2. **Verify Simulated Data Exclusion**: Trigger `[ RUN SIMULATED INCIDENT ]` on `/` and confirm it **never** enters `sync_queue` or `/cloud`.
3. **Verify Credential Rotation (Active Devices)**: Click **`🔄 ROTATE CREDENTIALS`** on an active device, run `python -m agent pair --code <NEW_CODE>`, and confirm syncing resumes with the new key while the old key is rejected (`401`).
4. **Verify Permanent Device Revocation**: Click **`⛔ REVOKE`** in `/cloud`, run `python -m agent sync-once`, and verify it reports `AUTH_REVOKED` without losing buffered local telemetry. Confirm revoked devices cannot be reactivated via rotation, pairing, or direct PostgREST `UPDATE`.
5. **Verify Free-Tier Retention**: Use **Cloud Storage Retention** in `/cloud` to configure both telemetry retention (1–90 days, default `14`) and incident/snapshot retention (7–365 days, default `90`, plus per-device cap of `250`) and purge expired records.

---

## Automated Testing

### Run All Local & Mocked Unit/Integration Tests (Default — Offline Safe)

```powershell
.\.venv\Scripts\Activate.ps1
python -m unittest discover -s tests -v
```

- **Phase 1 tests (18 tests)**: `test_agent.py`, `test_web_and_separation.py`, `test_phase1_audit_regressions.py` — real `psutil` collection, real SQLite WAL vault, real Flask test client.
- **Phase 2 mocked & static audit tests (19 tests)**: `test_phase2_auth_and_cloud_portal.py`, `test_phase2_ingestion_and_sync.py`, `test_phase2_sql_and_edge_security_audit.py`.
- **Phase 3 cadence, aggregation, dashboard & tenant-isolation tests (10 tests)**: `test_phase3_aggregation_and_cadence.py` (real local SQLite/`psutil`) and `test_phase3_dashboard_and_security.py` (mocked Supabase transport + real Flask test client).
- **Phase 4 reconstruction, Time Machine, reports, & security tests (15 tests)**: `test_phase4_reconstruction_and_reports.py` (real local loopback `HTTPError` cleanup check, missing-window & independent gap detection, deterministic analysis verification, PDF/JSON report integrity, zero header truncation/orphan protection, secret scrubbing, and cross-account isolation).
- **Phase 5 production-mode isolation, onboarding, Windows installer, & deployment tests**: `test_phase5_production_and_onboarding.py` (strict `APP_MODE=cloud_public` isolation verifying SQLite and private workstation endpoints stay disabled, HTTPS/HSTS/CSP/ProxyFix, auth rate limiting, `/healthz` & `/readyz`, onboarding workflow, clean secret-free Windows agent ZIP bundle, deployment config & Git hygiene).

### Phase 5: Public Cloud Mode, Windows Agent Installer, & Deployment Prep

- **Deployment & Operations Runbook**: See [docs/DEPLOYMENT_PHASE5.md](docs/DEPLOYMENT_PHASE5.md) for Render Free Tier deployment (`render.yaml`), container builds (`Dockerfile`), HTTPS + Supabase Auth redirect configuration, backups, rollback procedures, and the pre-launch checklist.
- **Local Production WSGI Dry Run (`APP_MODE=cloud_public`) on Windows PowerShell**:
  ```powershell
  $env:APP_MODE = "cloud_public"
  $env:FORCE_HTTPS = "0"
  $env:TRUST_PROXY_COUNT = "0"
  $env:FLASK_SECRET_KEY = (& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))")
  .\.venv\Scripts\waitress-serve.exe --listen=127.0.0.1:8000 --call wsgi:create_production_app
  ```
- **Windows Agent Guided Installer**: Available via `/download` (`/download/windows-agent-bundle.zip` + SHA-256 verification) or directly in `installer/windows/install_agent.ps1` (enforces explicit informed consent, user-scoped installation, Windows ACL credential locking, optional startup task, PyInstaller `.exe` build script, and clean `uninstall_agent.ps1`).

### Optional Live Cloud Security & Cross-Account Integration Tests

These tests are **skipped by default**, never overwrite `.env` or `data/device_credentials.json`, never intentionally crash the host, and use disposable test device IDs only:

```powershell
# 1. Run non-destructive live anonymous/unauthorized checks (Phase 2 + Phase 3)
$env:RUN_LIVE_SUPABASE_TESTS = "1"
.\.venv\Scripts\python.exe -m unittest tests.test_phase2_live_supabase_optional tests.test_phase3_live_supabase_optional -v

# 2. Optional: also verify cross-account isolation, disposable-device rotation/revocation, & Phase 4 incident/report isolation
$env:LIVE_TEST_EMAIL_A = "test-account-a@example.com"
$env:LIVE_TEST_PASSWORD_A = "YOUR_TEST_ACCOUNT_A_PASSWORD"
$env:LIVE_TEST_EMAIL_B = "test-account-b@example.com"
$env:LIVE_TEST_PASSWORD_B = "YOUR_TEST_ACCOUNT_B_PASSWORD"
.\.venv\Scripts\python.exe -m unittest tests.test_phase2_live_supabase_optional tests.test_phase3_live_supabase_optional tests.test_phase4_live_supabase_optional -v

# Clean up shell variables afterward
Remove-Item Env:\RUN_LIVE_SUPABASE_TESTS, Env:\LIVE_TEST_EMAIL_A, Env:\LIVE_TEST_PASSWORD_A, Env:\LIVE_TEST_EMAIL_B, Env:\LIVE_TEST_PASSWORD_B -ErrorAction SilentlyContinue
```

---

## Incident Classification & Known Limitations

- **Forensic Classification**:
  - `SUSPECTED` (`RESOURCE_ANOMALY` / `SUSPECTED_INTERRUPTION`) — sustained CPU/RAM/disk saturation or ungraceful same-boot monitoring gap; never labeled as a confirmed application crash.
  - `OBSERVED` (`OBSERVED_PROCESS_TERMINATION`) — watched process disappeared or respawned between polls (explicitly distinguished from a confirmed crash).
  - `CONFIRMED` (`CONFIRMED_UNEXPECTED_FAILURE`) — OS `boot_time` changed without a clean agent shutdown.
  - `SIMULATED` — isolated demo scenarios that never enter `metrics_history`, `sync_queue`, or Supabase Cloud.
- **Security & Operational Limitations**:
  - Local device credentials in `data/device_credentials.json` rely on OS filesystem ACLs (not yet wrapped in Windows DPAPI / macOS Keychain / Linux Secret Service).
  - Flask stores Supabase JWTs in signed `HttpOnly` session cookies (`FLASK_SECRET_KEY`); for multi-instance production deployments, migrate to server-side encrypted session storage behind HTTPS (`APP_BASE_URL=https://...`).
  - Automatic scheduled retention purging requires either clicking `[ APPLY & PURGE OLD TELEMETRY ]` in `/cloud` or enabling a `pg_cron` schedule in Supabase for `public.purge_expired_cloud_telemetry()`.
  - Billing, subscriptions, paid AI/APIs, public deployment, and multi-org RBAC are intentionally out of scope for Phase 4.
