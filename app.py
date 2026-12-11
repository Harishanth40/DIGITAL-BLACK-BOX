from datetime import datetime, timedelta, timezone
import os
import time
from typing import Any, Dict, Optional

from flask import Flask, jsonify, redirect, render_template, request
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

import analyzer
from cloud.config import CloudConfig
from cloud.security import SlidingWindowRateLimiter, resolve_flask_secret_key
from cloud.supabase_client import SupabaseClient
from cloud.web import create_cloud_blueprint
import database
import monitor

APP_VERSION = "5.0.0"

_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "font-src 'self' data:; "
    "img-src 'self' data: blob:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

# Narrowly scoped CSP applied ONLY on /cloud/billing when RAZORPAY_TEST_MODE_ENABLED=true
_BILLING_RAZORPAY_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://checkout.razorpay.com; "
    "style-src 'self' 'unsafe-inline'; "
    "font-src 'self' data:; "
    "img-src 'self' data: blob: https://checkout.razorpay.com https://cdn.razorpay.com; "
    "connect-src 'self' https://api.razorpay.com https://lumberjack.razorpay.com; "
    "frame-src 'self' https://api.razorpay.com https://checkout.razorpay.com; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

_SAFE_ERROR_COPY: Dict[int, tuple] = {
    400: ("Bad Request", "The request could not be validated. Please check your input and try again."),
    403: ("Access Denied", "You do not have permission to access this resource."),
    404: ("Resource Not Found", "The requested page or endpoint is not available."),
    405: ("Method Not Allowed", "This HTTP method is not supported for this endpoint."),
    413: ("Payload Too Large", "The submitted request exceeds the maximum allowed size."),
    429: ("Too Many Requests", "Rate limit exceeded. Please wait briefly before trying again."),
    500: ("Internal Server Error", "An unexpected server error occurred. No internal diagnostics were exposed."),
    503: ("Service Unavailable", "The service is temporarily unavailable or not fully configured."),
}


def _is_truthy(val: Optional[str]) -> bool:
    return (val or "").strip().lower() in ("1", "true", "yes", "on")


def _wants_json_response() -> bool:
    if request.path.startswith(("/api/", "/healthz", "/readyz")):
        return True
    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    return (
        best == "application/json"
        and request.accept_mimetypes[best] > request.accept_mimetypes["text/html"]
    )


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def create_app(
    db_path: Optional[str] = None,
    cloud_client: Optional[SupabaseClient] = None,
    app_mode: Optional[str] = None,
    secret_key: Optional[str] = None,
    rate_limiter: Optional[SlidingWindowRateLimiter] = None,
) -> Flask:
    """
    Factory for the Digital Black Box Flask application.

    Deployment Modes (`APP_MODE`):
    - `local` (default): Local forensic workstation (SQLite + `/api/*`) + Cloud SaaS Console.
    - `cloud_public`: Public SaaS deployment mode. Completely disables local SQLite
      initialization, local host telemetry, simulation routes, and workstation endpoints,
      serving the public SaaS website, legal pages, Windows agent download portal,
      customer onboarding, and authenticated Supabase multi-tenant Cloud Console.
    """
    flask_app = Flask(__name__)

    if cloud_client is not None:
        cloud_cfg = cloud_client.config
        if app_mode is not None:
            normalized = (app_mode or "local").strip().lower()
            is_public_cloud = normalized in ("cloud_public", "public", "production", "cloud")
        else:
            is_public_cloud = cloud_cfg.is_public_cloud
        resolved_client = cloud_client
    else:
        cloud_cfg = CloudConfig.from_env(app_mode_override=app_mode)
        is_public_cloud = cloud_cfg.is_public_cloud
        resolved_client = SupabaseClient(cloud_cfg)

    resolved_mode = "cloud_public" if is_public_cloud else "local"
    force_https = (
        cloud_cfg.force_https
        if app_mode is None
        else (bool(cloud_cfg.force_https) or (is_public_cloud and cloud_cfg.app_base_url.startswith("https://")))
    )
    trust_proxy_count = (
        cloud_cfg.trust_proxy_count
        if (app_mode is None or cloud_cfg.trust_proxy_count)
        else (1 if is_public_cloud else 0)
    )

    flask_app.config["APP_VERSION"] = APP_VERSION
    flask_app.config["APP_MODE"] = resolved_mode
    flask_app.config["IS_PUBLIC_CLOUD"] = is_public_cloud
    flask_app.config["FORCE_HTTPS"] = bool(force_https)
    flask_app.config["TRUST_PROXY_COUNT"] = int(trust_proxy_count)
    flask_app.config["DEBUG"] = False
    flask_app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
    flask_app.config["CLOUD_CLIENT"] = resolved_client
    flask_app.config["RATE_LIMITER"] = rate_limiter or SlidingWindowRateLimiter(
        enabled=cloud_cfg.rate_limit_enabled
    )

    raw_secret = secret_key if secret_key is not None else os.environ.get("FLASK_SECRET_KEY", "")
    flask_app.secret_key = resolve_flask_secret_key(
        raw_secret=raw_secret,
        is_public_cloud=is_public_cloud,
    )

    flask_app.config["SESSION_COOKIE_NAME"] = "dbb_session"
    flask_app.config["SESSION_COOKIE_PATH"] = "/"
    flask_app.config["SESSION_COOKIE_HTTPONLY"] = True
    flask_app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    flask_app.config["SESSION_COOKIE_SECURE"] = bool(
        is_public_cloud or force_https or cloud_cfg.app_base_url.startswith("https://")
    )
    flask_app.config["SESSION_REFRESH_EACH_REQUEST"] = False
    flask_app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)

    if trust_proxy_count > 0:
        flask_app.wsgi_app = ProxyFix(  # type: ignore[method-assign]
            flask_app.wsgi_app,
            x_for=trust_proxy_count,
            x_proto=trust_proxy_count,
            x_host=trust_proxy_count,
            x_prefix=trust_proxy_count,
        )

    @flask_app.before_request
    def _enforce_https_in_production():
        if not flask_app.config["FORCE_HTTPS"]:
            return None
        if request.path in ("/healthz", "/readyz"):
            return None
        if request.is_secure:
            return None
        if request.method in ("GET", "HEAD"):
            secure_url = request.url.replace("http://", "https://", 1)
            return redirect(secure_url, code=301)
        if _wants_json_response():
            return jsonify({"error": "HTTPS is required for this endpoint.", "status": 403}), 403
        return render_template(
            "error.html",
            status_code=403,
            error_title="HTTPS Required",
            error_message="This endpoint only accepts encrypted HTTPS connections.",
        ), 403

    @flask_app.after_request
    def _apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        allow_rzp_checkout = (
            request.path == "/cloud/billing"
            and bool(resolved_client.config.razorpay_test_mode_enabled)
            and resolved_client.config.billing_environment != "production"
        )
        response.headers.setdefault(
            "Permissions-Policy",
            'camera=(), microphone=(), geolocation=(), payment=(self "https://checkout.razorpay.com" "https://api.razorpay.com"), usb=()'
            if allow_rzp_checkout
            else "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        )
        response.headers.setdefault(
            "Cross-Origin-Opener-Policy",
            "same-origin-allow-popups" if allow_rzp_checkout else "same-origin",
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            _BILLING_RAZORPAY_CSP_POLICY if allow_rzp_checkout else _CSP_POLICY,
        )
        if request.is_secure or flask_app.config["FORCE_HTTPS"]:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        if request.path.startswith(("/cloud", "/api/cloud", "/auth", "/healthz", "/readyz")):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"
            if request.path.startswith(("/cloud", "/api/cloud", "/auth")):
                response.vary.add("Cookie")
        return response

    # ------------------------------------------------------------------
    # Safe Error Handlers (Never Leak Stack Traces or Internal Paths)
    # ------------------------------------------------------------------

    def _render_safe_error(code: int):
        title, message = _SAFE_ERROR_COPY.get(
            code, ("Request Error", "Unable to complete the request.")
        )
        if _wants_json_response():
            return jsonify({"error": message, "status": code}), code
        return (
            render_template(
                "error.html",
                status_code=code,
                error_title=title,
                error_message=message,
            ),
            code,
        )

    for _err_code in (400, 403, 404, 405, 413, 429, 503):
        flask_app.register_error_handler(
            _err_code, lambda _exc, c=_err_code: _render_safe_error(c)
        )

    @flask_app.errorhandler(Exception)
    def _handle_unexpected_exception(exc: Exception):
        if isinstance(exc, HTTPException):
            return _render_safe_error(int(exc.code or 500))
        flask_app.logger.exception("Unhandled application error on %s", request.path)
        return _render_safe_error(500)

    # ------------------------------------------------------------------
    # Production Health & Readiness Endpoints
    # ------------------------------------------------------------------

    @flask_app.route("/healthz", methods=["GET"])
    def healthz():
        return jsonify(
            {
                "status": "ok",
                "service": "digital-black-box",
                "version": APP_VERSION,
                "mode": flask_app.config["APP_MODE"],
                "timestamp_utc": _utc_now_iso(),
            }
        ), 200

    @flask_app.route("/readyz", methods=["GET"])
    def readyz():
        cfg = flask_app.config["CLOUD_CLIENT"].config
        if flask_app.config["IS_PUBLIC_CLOUD"]:
            ready = bool(cfg.is_configured)
            payload = {
                "status": "ready" if ready else "not_ready",
                "mode": "cloud_public",
                "version": APP_VERSION,
                "checks": {
                    "supabase_configured": bool(cfg.is_configured),
                    "local_workstation_disabled": True,
                    "public_signup_enabled": bool(cfg.public_signup_enabled),
                },
                "timestamp_utc": _utc_now_iso(),
            }
            return jsonify(payload), (200 if ready else 503)

        db_ready = bool(flask_app.config.get("BLACKBOX_DB_PATH"))
        return jsonify(
            {
                "status": "ready" if db_ready else "not_ready",
                "mode": "local",
                "version": APP_VERSION,
                "checks": {
                    "local_sqlite_ready": db_ready,
                    "supabase_configured": bool(cfg.is_configured),
                },
                "timestamp_utc": _utc_now_iso(),
            }
        ), (200 if db_ready else 503)

    # Register Cloud SaaS, Public Website, Legal, Download, Auth, & Onboarding Blueprint
    flask_app.register_blueprint(create_cloud_blueprint())

    # ------------------------------------------------------------------
    # Mode Split: Public Cloud SaaS vs Private Local Workstation
    # ------------------------------------------------------------------

    if is_public_cloud:
        flask_app.config["BLACKBOX_DB_PATH"] = None

        @flask_app.route("/", methods=["GET"])
        def public_home():
            return render_template("public_landing.html", active_public_nav="home")

        return flask_app

    # Local Workstation Mode (Default — preserves Phases 1-4 local forensics)
    target_db = db_path or database.get_db_path()
    flask_app.config["BLACKBOX_DB_PATH"] = target_db
    database.init_db(db_path=target_db)

    def _db() -> str:
        return flask_app.config["BLACKBOX_DB_PATH"]

    def _compute_agent_health(
        agent_state: Optional[Dict[str, Any]],
        latest_metric: Optional[Dict[str, Any]],
        now_ts: float,
    ) -> Dict[str, Any]:
        sampling = float(agent_state.get("sampling_interval") or 1.0) if agent_state else 1.0
        stale_threshold = max(10.0, sampling * 5.0)

        latest_metric_ts = (
            float(latest_metric["timestamp"])
            if latest_metric and latest_metric.get("timestamp")
            else None
        )
        telemetry_delta = (
            (now_ts - latest_metric_ts) if latest_metric_ts is not None else None
        )
        telemetry_age = abs(telemetry_delta) if telemetry_delta is not None else None
        telemetry_fresh = (
            telemetry_delta is not None and -10.0 <= telemetry_delta <= stale_threshold
        )

        if not agent_state:
            if telemetry_fresh:
                return {
                    "status": "ONLINE",
                    "agent_status": "ONLINE // TELEMETRY ACTIVE",
                    "recording_active": True,
                    "agent_connected": True,
                    "telemetry_fresh": True,
                    "heartbeat_age_seconds": None,
                    "telemetry_age_seconds": round(telemetry_age, 1),
                    "stale_threshold_seconds": stale_threshold,
                }
            return {
                "status": "AWAITING_AGENT",
                "agent_status": "AWAITING AGENT",
                "recording_active": False,
                "agent_connected": False,
                "telemetry_fresh": False,
                "heartbeat_age_seconds": None,
                "telemetry_age_seconds": round(telemetry_age, 1)
                if telemetry_age is not None
                else None,
                "stale_threshold_seconds": stale_threshold,
            }

        last_hb = float(agent_state.get("last_heartbeat") or 0.0)
        hb_age = max(0.0, now_ts - last_hb) if last_hb > 0 else None
        state_status = str(agent_state.get("status") or "").upper()
        heartbeat_fresh = (
            state_status == "ONLINE"
            and hb_age is not None
            and hb_age <= stale_threshold
        )

        if state_status == "STOPPED":
            return {
                "status": "AGENT_OFFLINE",
                "agent_status": "AGENT OFFLINE // STANDBY",
                "recording_active": False,
                "agent_connected": False,
                "telemetry_fresh": False,
                "heartbeat_age_seconds": round(hb_age, 1) if hb_age is not None else None,
                "telemetry_age_seconds": round(telemetry_age, 1)
                if telemetry_age is not None
                else None,
                "stale_threshold_seconds": stale_threshold,
            }

        if heartbeat_fresh and telemetry_fresh:
            return {
                "status": "ONLINE",
                "agent_status": "ONLINE // RECORDING",
                "recording_active": True,
                "agent_connected": True,
                "telemetry_fresh": True,
                "heartbeat_age_seconds": round(hb_age, 1),
                "telemetry_age_seconds": round(telemetry_age, 1),
                "stale_threshold_seconds": stale_threshold,
            }

        if heartbeat_fresh and not telemetry_fresh:
            return {
                "status": "DEGRADED",
                "agent_status": "AGENT STALLED // STALE TELEMETRY",
                "recording_active": False,
                "agent_connected": False,
                "telemetry_fresh": False,
                "heartbeat_age_seconds": round(hb_age, 1),
                "telemetry_age_seconds": round(telemetry_age, 1)
                if telemetry_age is not None
                else None,
                "stale_threshold_seconds": stale_threshold,
            }

        return {
            "status": "AGENT_OFFLINE",
            "agent_status": "AGENT OFFLINE // STANDBY",
            "recording_active": False,
            "agent_connected": False,
            "telemetry_fresh": False,
            "heartbeat_age_seconds": round(hb_age, 1) if hb_age is not None else None,
            "telemetry_age_seconds": round(telemetry_age, 1)
            if telemetry_age is not None
            else None,
            "stale_threshold_seconds": stale_threshold,
        }

    @flask_app.route("/")
    def index():
        return render_template("index.html")

    @flask_app.route("/api/status", methods=["GET"])
    def get_status():
        now = time.time()
        db_file = _db()
        stats = database.get_stats(db_path=db_file)
        recent = database.get_recent_metrics(limit=1, db_path=db_file)
        latest_metric = recent[0] if recent else None

        agent_state = database.get_agent_state(db_path=db_file)
        device = database.get_primary_device(db_path=db_file)
        health = _compute_agent_health(agent_state, latest_metric, now)

        if health["telemetry_fresh"] and latest_metric is not None:
            current_metrics = dict(latest_metric)
            current_metrics["stale"] = False
        else:
            current_metrics = {
                "cpu_percent": 0.0,
                "memory_percent": 0.0,
                "disk_percent": 0.0,
                "net_sent": 0,
                "net_recv": 0,
                "processes": [],
                "stale": True,
            }

        incidents = database.get_all_incidents(db_path=db_file)
        last_incident = incidents[0] if incidents else None
        real_incidents_list = [i for i in incidents if not i.get("is_simulated")]
        last_real_incident = real_incidents_list[0] if real_incidents_list else None
        sync_stats = database.get_sync_queue_stats(db_path=db_file)

        if agent_state and agent_state.get("started_at") and health["recording_active"]:
            duration = max(0, int(now - float(agent_state["started_at"])))
        else:
            duration = 0
        h, r = divmod(duration, 3600)
        m, s = divmod(r, 60)
        recording_duration_str = f"{h:02d}:{m:02d}:{s:02d}"

        return jsonify(
            {
                "status": health["status"],
                "agent_status": health["agent_status"],
                "recording_active": health["recording_active"],
                "agent_connected": health["agent_connected"],
                "telemetry_fresh": health["telemetry_fresh"],
                "heartbeat_age_seconds": health["heartbeat_age_seconds"],
                "telemetry_age_seconds": health["telemetry_age_seconds"],
                "last_telemetry_time": (
                    latest_metric["formatted_time"] if latest_metric else None
                ),
                "agent_version": agent_state.get("agent_version") if agent_state else None,
                "device_id": (
                    agent_state["device_id"]
                    if agent_state
                    else (device["device_id"] if device else None)
                ),
                "device_metadata": device,
                "sampling_interval": (
                    agent_state.get("sampling_interval") if agent_state else 1.0
                ),
                "buffer_window_seconds": (
                    agent_state.get("buffer_window_seconds") if agent_state else 300
                ),
                "buffer_samples": stats["buffer_samples"],
                "watched_processes": (
                    agent_state.get("watched_processes", []) if agent_state else []
                ),
                "uptime_seconds": stats["uptime_seconds"],
                "recording_duration": recording_duration_str,
                "total_events": stats["total_events"],
                "real_events": stats["real_events"],
                "total_incidents": stats["total_incidents"],
                "real_incidents": stats["real_incidents"],
                "simulated_incidents": stats["simulated_incidents"],
                "current_metrics": current_metrics,
                "last_incident": last_incident,
                "last_real_incident": last_real_incident,
                "sync_queue": sync_stats,
            }
        )

    @flask_app.route("/api/device", methods=["GET"])
    def get_device():
        db_file = _db()
        agent_state = database.get_agent_state(db_path=db_file)
        device = database.get_primary_device(db_path=db_file)
        recent = database.get_recent_metrics(limit=1, db_path=db_file)
        latest_metric = recent[0] if recent else None
        health = _compute_agent_health(agent_state, latest_metric, time.time())
        return jsonify(
            {
                "device": device,
                "agent": agent_state,
                "health": health,
            }
        )

    @flask_app.route("/api/sync-queue", methods=["GET"])
    def get_sync_queue():
        db_file = _db()
        stats = database.get_sync_queue_stats(db_path=db_file)
        limit = max(1, min(100, request.args.get("limit", default=20, type=int)))
        include_items = _is_truthy(request.args.get("preview"))
        payload: Dict[str, Any] = {
            "mode": "CLOUD_SYNC_ENABLED"
            if CloudConfig.from_env(load_dotenv=False).cloud_sync_enabled
            else "LOCAL_OFFLINE_BUFFER",
            "cloud_sync_enabled": CloudConfig.from_env(
                load_dotenv=False
            ).cloud_sync_enabled,
            "stats": stats,
        }
        if include_items:
            payload["pending_items"] = database.get_pending_sync_items(
                limit=limit, db_path=db_file
            )
        return jsonify(payload)

    @flask_app.route("/api/stream", methods=["GET"])
    def get_stream():
        limit = max(1, min(500, request.args.get("limit", default=100, type=int)))
        category = request.args.get("category", default="ALL", type=str)
        origin = request.args.get("origin", default="ALL", type=str)
        events = database.get_events_stream(
            limit=limit,
            category_filter=category,
            origin_filter=origin,
            db_path=_db(),
        )
        return jsonify({"events": events})

    @flask_app.route("/api/pulse", methods=["GET"])
    def get_pulse():
        db_file = _db()
        limit = max(1, min(300, request.args.get("limit", default=40, type=int)))
        include_stale = _is_truthy(request.args.get("include_stale"))
        if include_stale:
            metrics = database.get_recent_metrics(limit=limit, db_path=db_file)
        else:
            agent_state = database.get_agent_state(db_path=db_file)
            window = (
                int(agent_state.get("buffer_window_seconds") or 300)
                if agent_state
                else 300
            )
            now = time.time()
            metrics = database.get_metrics_window(
                start_ts=now - window, end_ts=now + 5, db_path=db_file
            )[-limit:]
        return jsonify({"metrics": metrics})

    @flask_app.route("/api/incidents", methods=["GET"])
    def get_incidents():
        origin = request.args.get("origin", default="ALL", type=str)
        verification = request.args.get("verification", default="ALL", type=str)
        incidents = database.get_all_incidents(
            origin_filter=origin,
            verification_filter=verification,
            db_path=_db(),
        )
        return jsonify({"incidents": incidents})

    @flask_app.route("/api/incidents/<path:incident_id>", methods=["GET"])
    def get_incident(incident_id: str):
        inc = database.get_incident_by_id(incident_id, db_path=_db())
        if not inc:
            return jsonify({"error": "Incident not found"}), 404
        return jsonify({"incident": inc})

    @flask_app.route("/api/reconstruct/<path:incident_id>", methods=["GET"])
    def reconstruct(incident_id: str):
        payload = analyzer.analyze_incident_reconstruction(incident_id, db_path=_db())
        if not payload:
            return jsonify({"error": "Incident reconstruction failed or not found"}), 404
        return jsonify(payload)

    @flask_app.route("/api/simulate", methods=["POST"])
    def run_simulation():
        db_file = _db()
        device = database.get_primary_device(db_path=db_file)
        device_id = device["device_id"] if device else ""
        incident = monitor.trigger_simulation(db_path=db_file, device_id=device_id)
        return jsonify(
            {
                "message": "Simulated failure successfully executed (isolated from real telemetry).",
                "simulation_mode": True,
                "incident": incident,
            }
        )

    @flask_app.route("/api/report/<path:incident_id>", methods=["GET", "POST"])
    def report(incident_id: str):
        rpt = analyzer.generate_forensic_report(incident_id, db_path=_db())
        if not rpt:
            return jsonify({"error": "Failed to generate report"}), 404
        return jsonify(rpt)

    @flask_app.route("/api/reports", methods=["GET"])
    def list_reports():
        limit = max(1, min(100, request.args.get("limit", default=50, type=int)))
        reports = database.get_all_reports(limit=limit, db_path=_db())
        return jsonify({"reports": reports})

    return flask_app


_DEFAULT_APP: Optional[Flask] = None


def __getattr__(name: str) -> Any:
    """Lazy backwards-compatible `app.app` export (avoids import-time SQLite side effects)."""
    global _DEFAULT_APP
    if name == "app":
        if _DEFAULT_APP is None:
            _DEFAULT_APP = create_app()
        return _DEFAULT_APP
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def get_server_config() -> Dict[str, Any]:
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    debug = _is_truthy(os.environ.get("FLASK_DEBUG", "0"))
    return {"host": host, "port": port, "debug": debug}


if __name__ == "__main__":
    cfg = get_server_config()
    active_app = create_app()
    print("==================================================")
    print(" DIGITAL BLACK BOX FORENSIC INVESTIGATION SYSTEM ")
    print(f" Mode   : {active_app.config['APP_MODE'].upper()} ")
    print(f" Server : http://{cfg['host']}:{cfg['port']} ")
    if not active_app.config["IS_PUBLIC_CLOUD"]:
        print(" Note   : Run `python -m agent` in a separate terminal ")
        print("          to stream real host telemetry. ")
    print("==================================================")
    active_app.run(host=cfg["host"], port=cfg["port"], debug=cfg["debug"])
