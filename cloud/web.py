from datetime import datetime, timezone
from functools import wraps
import hmac
import json
import math
import re
import secrets
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from flask import (
    Blueprint,
    Response,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from cloud.config import CloudConfig
from cloud.dashboard import (
    build_fleet_overview,
    classify_device_status,
    classify_telemetry_freshness,
    downsample_telemetry_for_charts,
    epoch_to_iso_utc,
    estimate_storage_overview,
    parse_iso_utc,
    resolve_time_range,
)
from cloud.payments import (
    build_upgrade_quote,
    format_billing_notification_for_ui,
    format_payment_dispute_for_ui,
    format_payment_refund_for_ui,
    format_payment_transaction_for_ui,
    is_valid_hex_sha256,
    is_valid_razorpay_payment_id,
    is_valid_razorpay_subscription_id,
    validate_paid_plan_code,
    validate_razorpay_key_id,
)
from cloud.reconstruction import (
    build_cloud_incident_reconstruction,
    is_simulated_incident_record,
    strip_sensitive_fields,
)
from cloud.reports import (
    build_forensic_json_report,
    build_forensic_pdf_report,
    make_report_filename,
)
from cloud.security import (
    build_windows_agent_bundle,
    is_safe_relative_redirect,
)
from cloud.subscriptions import (
    build_plan_change_preview,
    clamp_time_range_days_for_plan,
    estimate_plan_storage_and_capacity,
    load_plan_catalog,
    ordered_plans,
    resolve_user_entitlements,
)
from cloud.supabase_client import SupabaseClient, SupabaseError

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

SESSION_KEY = "cloud_auth"
CSRF_KEY = "csrf_token"
AGENT_BUNDLE_VERSION = "2.1.1"
_FORBIDDEN_SELF_MUTATION_FIELDS = frozenset(
    {
        "plan_code",
        "subscription_status",
        "status",
        "beta_grandfathered",
        "max_active_devices",
        "entitlements",
        "billing_provider",
    }
)


def get_csrf_token() -> str:
    tok = session.get(CSRF_KEY)
    if not tok:
        tok = secrets.token_hex(32)
        session[CSRF_KEY] = tok
    return str(tok)


def _validate_csrf() -> bool:
    expected = session.get(CSRF_KEY)
    if not expected:
        return False
    provided = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token")
        or (request.get_json(silent=True) or {}).get("csrf_token")
        or ""
    )
    return bool(provided) and hmac.compare_digest(str(expected), str(provided))


def _is_safe_next_url(target: Optional[str]) -> bool:
    return is_safe_relative_redirect(target)


def _client_ip_key() -> str:
    return (request.remote_addr or "unknown").strip()[:64]


def _check_rate_limit(
    bucket: str,
    limit: int,
    window_seconds: int = 60,
    subject: Optional[str] = None,
) -> Tuple[bool, int]:
    limiter = current_app.config.get("RATE_LIMITER")
    if limiter is None:
        return True, 0
    key = subject or _client_ip_key()
    return limiter.check(bucket=bucket, client_key=key, limit=limit, window_seconds=window_seconds)


def _get_client() -> SupabaseClient:
    return current_app.config["CLOUD_CLIENT"]


def _store_auth_session(
    auth_payload: Dict[str, Any],
    recovery_mode: bool = False,
    rotate_csrf: bool = False,
) -> Dict[str, Any]:
    now = time.time()
    user = auth_payload.get("user") if isinstance(auth_payload.get("user"), dict) else {}
    expires_in = int(auth_payload.get("expires_in") or 3600)
    record = {
        "access_token": str(auth_payload.get("access_token") or ""),
        "refresh_token": str(auth_payload.get("refresh_token") or ""),
        "expires_at": now + expires_in,
        "recovery_mode": bool(recovery_mode),
        "user": {
            "id": str(user.get("id") or ""),
            "email": str(user.get("email") or ""),
            "email_confirmed_at": user.get("email_confirmed_at"),
            "display_name": str(
                (user.get("user_metadata") or {}).get("display_name") or ""
            ),
        },
    }
    session.permanent = True
    session[SESSION_KEY] = record
    if rotate_csrf:
        session[CSRF_KEY] = secrets.token_hex(32)
    session.modified = True
    return record


def get_valid_cloud_session() -> Optional[Dict[str, Any]]:
    data = session.get(SESSION_KEY)
    if not isinstance(data, dict) or not data.get("access_token"):
        return None

    now = time.time()
    expires_at = float(data.get("expires_at") or 0)
    if expires_at > (now + 60):
        return data

    refresh_token = data.get("refresh_token")
    if not refresh_token:
        session.pop(SESSION_KEY, None)
        return None

    try:
        refreshed = _get_client().refresh_session(refresh_token)
        if not refreshed.get("access_token"):
            session.pop(SESSION_KEY, None)
            return None
        if not refreshed.get("user") and data.get("user"):
            refreshed["user"] = data["user"]
        return _store_auth_session(refreshed, recovery_mode=bool(data.get("recovery_mode")))
    except SupabaseError:
        session.pop(SESSION_KEY, None)
        return None


def cloud_login_required(api: bool = False) -> Callable:
    def decorator(view_fn: Callable) -> Callable:
        @wraps(view_fn)
        def wrapped(*args: Any, **kwargs: Any):
            auth_session = get_valid_cloud_session()
            if not auth_session or auth_session.get("recovery_mode"):
                if api:
                    return jsonify({"error": "Authentication required."}), 401
                next_url = request.path
                return redirect(url_for("cloud_web.login", next=next_url))
            return view_fn(*args, **kwargs)

        return wrapped

    return decorator


def _pagination_meta(page: int, page_size: int, total_items: int) -> Dict[str, Any]:
    total_pages = max(1, math.ceil(total_items / max(1, page_size)))
    return {
        "page": page,
        "page_size": page_size,
        "total_items": total_items,
        "total_pages": total_pages,
        "has_prev": page > 1,
        "has_next": page < total_pages,
    }


def create_cloud_blueprint() -> Blueprint:
    bp = Blueprint("cloud_web", __name__)

    @bp.app_context_processor
    def _inject_cloud_context() -> Dict[str, Any]:
        auth_session = session.get(SESSION_KEY) if isinstance(session.get(SESSION_KEY), dict) else None
        is_authenticated = bool(
            auth_session
            and auth_session.get("access_token")
            and not auth_session.get("recovery_mode")
        )
        cfg = _get_client().config
        return {
            "csrf_token": get_csrf_token,
            "cloud_configured": cfg.is_configured,
            "cloud_authenticated": is_authenticated,
            "cloud_user": auth_session.get("user") if is_authenticated else None,
            "is_public_cloud": bool(current_app.config.get("IS_PUBLIC_CLOUD", False)),
            "public_signup_enabled": bool(cfg.public_signup_enabled),
            "app_mode": str(current_app.config.get("APP_MODE", "local")),
            "app_version": str(current_app.config.get("APP_VERSION", "5.0.0")),
            "agent_version": AGENT_BUNDLE_VERSION,
            "public_supabase_url": cfg.supabase_url if cfg.is_configured else "",
            "public_app_base_url": cfg.app_base_url,
        }

    # ------------------------------------------------------------------
    # Public SaaS Website, Legal Drafts, & Windows Agent Downloads (Phase 5)
    # ------------------------------------------------------------------

    @bp.route("/landing", methods=["GET"])
    def public_landing_page():
        return render_template("public_landing.html", active_public_nav="home")

    @bp.route("/download", methods=["GET"])
    def public_download_page():
        _, bundle_sha256, included_files = build_windows_agent_bundle()
        return render_template(
            "public_download.html",
            active_public_nav="download",
            bundle_sha256=bundle_sha256,
            bundle_file_count=len(included_files),
            bundle_version=AGENT_BUNDLE_VERSION,
        )

    @bp.route("/download/windows-agent-bundle.zip", methods=["GET"])
    def download_windows_agent_bundle():
        allowed, retry_after = _check_rate_limit("download_bundle", limit=20, window_seconds=60)
        if not allowed:
            resp = jsonify({"error": "Download rate limit exceeded. Please retry shortly."})
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            return resp
        zip_bytes, sha256_hex, _ = build_windows_agent_bundle()
        filename = f"digital-black-box-windows-agent-v{AGENT_BUNDLE_VERSION}.zip"
        resp = Response(zip_bytes, status=200, mimetype="application/zip")
        resp.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        resp.headers["X-Content-SHA256"] = sha256_hex
        resp.headers["Cache-Control"] = "public, max-age=300"
        return resp

    @bp.route("/download/windows-agent-bundle.sha256", methods=["GET"])
    def download_windows_agent_sha256():
        _, sha256_hex, _ = build_windows_agent_bundle()
        filename = f"digital-black-box-windows-agent-v{AGENT_BUNDLE_VERSION}.zip"
        body = f"{sha256_hex}  {filename}\n".encode("utf-8")
        resp = Response(body, status=200, mimetype="text/plain; charset=utf-8")
        resp.headers["Cache-Control"] = "public, max-age=300"
        return resp

    @bp.route("/privacy", methods=["GET"])
    def public_privacy_page():
        return render_template("public_privacy.html", active_public_nav="privacy")

    @bp.route("/terms", methods=["GET"])
    def public_terms_page():
        return render_template("public_terms.html", active_public_nav="terms")

    @bp.route("/refund-policy", methods=["GET"])
    def public_refund_policy_page():
        return render_template("public_refund_policy.html", active_public_nav="refund_policy")

    @bp.route("/pricing", methods=["GET"])
    def public_pricing_page():
        catalog = load_plan_catalog()
        cfg = _get_client().config
        return render_template(
            "public_pricing.html",
            active_public_nav="pricing",
            plans=ordered_plans(catalog),
            payment_mode=cfg.payment_mode,
            payments_live_mode_enabled=bool(cfg.payment_mode == "live"),
            new_checkouts_allowed=bool(cfg.new_checkouts_allowed),
        )

    # ------------------------------------------------------------------
    # Authentication Pages (Supabase Auth)
    # ------------------------------------------------------------------

    @bp.route("/auth/register", methods=["GET", "POST"])
    def register():
        if not _get_client().config.public_signup_enabled:
            if request.method == "POST" and (
                request.is_json
                or request.accept_mimetypes.best_match(["application/json", "text/html"])
                == "application/json"
            ):
                return (
                    jsonify(
                        {
                            "error": "Closed Beta: Public account registration is disabled. Sign in with an existing or invited account.",
                            "closed_beta": True,
                        }
                    ),
                    403,
                )
            return (
                render_template(
                    "auth_register.html",
                    closed_beta=True,
                    info="Closed Beta — Invite-Only Access: Public account registration is currently disabled.",
                ),
                403,
            )

        error = None
        info = None
        email_val = ""
        display_name_val = ""

        if request.method == "POST":
            allowed, retry_after = _check_rate_limit("auth_register", limit=10, window_seconds=60)
            if not allowed:
                resp = Response(
                    render_template(
                        "auth_register.html",
                        error="Too many registration attempts. Please wait a minute and try again.",
                    ),
                    status=429,
                    mimetype="text/html",
                )
                resp.headers["Retry-After"] = str(retry_after)
                return resp

            if not _validate_csrf():
                return render_template(
                    "auth_register.html",
                    error="Invalid security token. Please reload and try again.",
                ), 400

            email_val = (request.form.get("email") or "").strip().lower()
            display_name_val = (request.form.get("display_name") or "").strip()[:120]
            password = request.form.get("password") or ""
            confirm = request.form.get("confirm_password") or ""

            if not email_val or "@" not in email_val:
                error = "Please enter a valid email address."
            elif len(password) < 8:
                error = "Password must be at least 8 characters long."
            elif password != confirm:
                error = "Passwords do not match."
            else:
                client = _get_client()
                redirect_to = f"{client.config.app_base_url}/auth/callback"
                try:
                    result = client.sign_up(
                        email=email_val,
                        password=password,
                        display_name=display_name_val,
                        email_redirect_to=redirect_to,
                    )
                    if result.get("access_token") and (result.get("user") or {}).get("email_confirmed_at"):
                        _store_auth_session(result, rotate_csrf=True)
                        return redirect(url_for("cloud_web.cloud_console"))
                    return render_template(
                        "auth_verify.html",
                        email=email_val,
                        info="Account created. Check your inbox and click the verification link before signing in.",
                    )
                except SupabaseError as exc:
                    error = exc.message

        return render_template(
            "auth_register.html",
            error=error,
            info=info,
            email=email_val,
            display_name=display_name_val,
        )

    @bp.route("/auth/login", methods=["GET", "POST"])
    def login():
        error = None
        unverified_email = None
        email_val = ""
        next_url = request.args.get("next") or request.form.get("next") or ""

        if request.method == "GET" and get_valid_cloud_session() and not session.get(SESSION_KEY, {}).get("recovery_mode"):
            return redirect(url_for("cloud_web.cloud_console"))

        if request.method == "POST":
            allowed, retry_after = _check_rate_limit("auth_login", limit=15, window_seconds=60)
            if not allowed:
                resp = Response(
                    render_template(
                        "auth_login.html",
                        error="Too many sign-in attempts. Please wait a minute and try again.",
                        next_url=next_url,
                    ),
                    status=429,
                    mimetype="text/html",
                )
                resp.headers["Retry-After"] = str(retry_after)
                return resp

            if not _validate_csrf():
                return render_template(
                    "auth_login.html",
                    error="Invalid security token. Please reload and try again.",
                    next_url=next_url,
                ), 400

            email_val = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""

            if not email_val or not password:
                error = "Email and password are required."
            else:
                try:
                    result = _get_client().sign_in_with_password(email_val, password)
                    if not result.get("access_token"):
                        error = "Sign-in did not return an active session."
                    else:
                        _store_auth_session(result, recovery_mode=False, rotate_csrf=True)
                        target = next_url if _is_safe_next_url(next_url) else url_for("cloud_web.cloud_console")
                        return redirect(target)
                except SupabaseError as exc:
                    msg_lower = exc.message.lower()
                    if "confirm" in msg_lower or "verif" in msg_lower or exc.error_code == "email_not_confirmed":
                        unverified_email = email_val
                        error = "Email address is not verified yet. Please verify your email or resend the confirmation link."
                    else:
                        error = exc.message

        return render_template(
            "auth_login.html",
            error=error,
            email=email_val,
            unverified_email=unverified_email,
            next_url=next_url,
        )

    @bp.route("/auth/logout", methods=["POST"])
    def logout():
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = session.pop(SESSION_KEY, None)
        session.clear()
        if isinstance(auth_session, dict) and auth_session.get("access_token"):
            _get_client().sign_out(auth_session["access_token"])
        return redirect(url_for("cloud_web.login"))

    @bp.route("/auth/verify", methods=["GET"])
    def verify_page():
        email = (request.args.get("email") or "").strip().lower()
        return render_template(
            "auth_verify.html",
            email=email,
            info="Check your email inbox to verify your Digital Black Box account.",
        )

    @bp.route("/auth/resend-verification", methods=["POST"])
    def resend_verification():
        allowed, retry_after = _check_rate_limit("auth_resend", limit=6, window_seconds=60)
        if not allowed:
            resp = Response(
                render_template(
                    "auth_verify.html",
                    error="Too many verification resend requests. Please wait before trying again.",
                ),
                status=429,
                mimetype="text/html",
            )
            resp.headers["Retry-After"] = str(retry_after)
            return resp
        if not _validate_csrf():
            return render_template(
                "auth_verify.html",
                error="Invalid security token. Please try again.",
            ), 400
        email = (request.form.get("email") or "").strip().lower()
        if not email or "@" not in email:
            return render_template(
                "auth_verify.html",
                error="Please provide a valid email address.",
            ), 400
        try:
            client = _get_client()
            client.resend_signup_verification(
                email=email,
                email_redirect_to=f"{client.config.app_base_url}/auth/callback",
            )
            return render_template(
                "auth_verify.html",
                email=email,
                info="Verification email sent. Please check your inbox and spam folder.",
            )
        except SupabaseError as exc:
            return render_template("auth_verify.html", email=email, error=exc.message)

    @bp.route("/auth/reset-password", methods=["GET", "POST"])
    def reset_password():
        mode = request.args.get("mode") or request.form.get("mode") or "request"
        error = None
        info = None
        email_val = ""

        if request.method == "POST":
            allowed, retry_after = _check_rate_limit("auth_reset", limit=10, window_seconds=60)
            if not allowed:
                resp = Response(
                    render_template(
                        "auth_reset.html",
                        mode=mode,
                        error="Too many password reset attempts. Please wait a minute and try again.",
                    ),
                    status=429,
                    mimetype="text/html",
                )
                resp.headers["Retry-After"] = str(retry_after)
                return resp

            if not _validate_csrf():
                return render_template(
                    "auth_reset.html",
                    mode=mode,
                    error="Invalid security token. Please reload and try again.",
                ), 400

            if mode == "update":
                auth_session = get_valid_cloud_session()
                new_password = request.form.get("password") or ""
                confirm = request.form.get("confirm_password") or ""
                if not auth_session:
                    error = "Password recovery session expired. Request a new reset link."
                    mode = "request"
                elif len(new_password) < 8:
                    error = "New password must be at least 8 characters long."
                elif new_password != confirm:
                    error = "Passwords do not match."
                else:
                    try:
                        _get_client().update_user_password(
                            auth_session["access_token"], new_password
                        )
                        session.clear()
                        return render_template(
                            "auth_login.html",
                            info="Password updated successfully. Please sign in with your new password.",
                        )
                    except SupabaseError as exc:
                        error = exc.message
            else:
                email_val = (request.form.get("email") or "").strip().lower()
                if not email_val or "@" not in email_val:
                    error = "Please enter a valid email address."
                else:
                    try:
                        client = _get_client()
                        client.reset_password_for_email(
                            email=email_val,
                            redirect_to=f"{client.config.app_base_url}/auth/callback",
                        )
                        info = "If an account exists for that email, a password reset link has been sent."
                    except SupabaseError as exc:
                        error = exc.message

        return render_template(
            "auth_reset.html",
            mode=mode,
            error=error,
            info=info,
            email=email_val,
        )

    @bp.route("/auth/callback", methods=["GET"])
    def auth_callback():
        return render_template("auth_callback.html")

    @bp.route("/auth/session-from-callback", methods=["POST"])
    def session_from_callback():
        allowed, retry_after = _check_rate_limit("auth_callback", limit=15, window_seconds=60)
        if not allowed:
            resp = jsonify({"error": "Too many authentication callback requests."})
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            return resp
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        body = request.get_json(silent=True) or {}
        access_token = str(body.get("access_token") or "").strip()
        refresh_token = str(body.get("refresh_token") or "").strip()
        flow_type = str(body.get("type") or "").strip().lower()
        try:
            expires_in = int(body.get("expires_in") or 3600)
        except (TypeError, ValueError):
            expires_in = 3600

        if not access_token:
            return jsonify({"error": "Missing access token from auth callback."}), 400

        try:
            user = _get_client().get_user(access_token)
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), 401

        is_recovery = flow_type == "recovery"
        _store_auth_session(
            {
                "access_token": access_token,
                "refresh_token": refresh_token,
                "expires_in": expires_in,
                "user": user,
            },
            recovery_mode=is_recovery,
            rotate_csrf=not is_recovery,
        )

        next_redirect = (
            url_for("cloud_web.reset_password", mode="update")
            if is_recovery
            else url_for("cloud_web.cloud_console")
        )
        return jsonify({"ok": True, "redirect": next_redirect})

    # ------------------------------------------------------------------
    # Protected Multi-Page Cloud SaaS Dashboard (Phase 3)
    # ------------------------------------------------------------------

    @bp.route("/cloud", methods=["GET"])
    @cloud_login_required(api=False)
    def cloud_console():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        return render_template(
            "cloud_overview.html",
            user=auth_session["user"],
            active_nav="overview",
            page_title="Fleet Overview",
        )

    @bp.route("/cloud/devices", methods=["GET"])
    @cloud_login_required(api=False)
    def cloud_devices_page():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        return render_template(
            "cloud_devices.html",
            user=auth_session["user"],
            active_nav="devices",
            page_title="Devices",
        )

    @bp.route("/cloud/devices/<device_id>", methods=["GET"])
    @cloud_login_required(api=False)
    def cloud_device_detail_page(device_id: str):
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        return render_template(
            "cloud_device_detail.html",
            user=auth_session["user"],
            active_nav="devices",
            page_title="Device Detail",
            device_id=device_id,
        )

    @bp.route("/cloud/monitoring", methods=["GET"])
    @cloud_login_required(api=False)
    def cloud_monitoring_page():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        return render_template(
            "cloud_monitoring.html",
            user=auth_session["user"],
            active_nav="monitoring",
            page_title="Live Monitoring",
            selected_device_id=(request.args.get("device_id") or "").strip(),
        )

    @bp.route("/cloud/incidents", methods=["GET"])
    @cloud_login_required(api=False)
    def cloud_incidents_page():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        return render_template(
            "cloud_incidents.html",
            user=auth_session["user"],
            active_nav="incidents",
            page_title="Incidents",
            selected_device_id=(request.args.get("device_id") or "").strip(),
        )

    @bp.route("/cloud/incidents/<incident_id>", methods=["GET"])
    @cloud_login_required(api=False)
    def cloud_incident_detail_page(incident_id: str):
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        return render_template(
            "cloud_incident_detail.html",
            user=auth_session["user"],
            active_nav="incidents",
            page_title="Cloud Incident Investigation",
            incident_id=incident_id,
        )

    @bp.route("/cloud/settings", methods=["GET"])
    @cloud_login_required(api=False)
    def cloud_settings_page():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        return render_template(
            "cloud_settings.html",
            user=auth_session["user"],
            active_nav="settings",
            page_title="Settings & Storage",
            default_retention_days=_get_client().config.retention_days,
        )

    @bp.route("/cloud/account", methods=["GET"])
    @cloud_login_required(api=False)
    def cloud_account_page():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        return render_template(
            "cloud_account.html",
            user=auth_session["user"],
            active_nav="account",
            page_title="Account & Security",
        )

    def _resolve_account_entitlements(
        token: str,
        user_id: str,
        devices: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Server-side authoritative entitlement resolution using RLS-scoped queries.
        Returns (entitlement_dict, plan_catalog_dict).
        """
        client = _get_client()
        db_plans = client.list_subscription_plans(token)
        catalog = load_plan_catalog(db_plan_rows=db_plans)
        sub_row = client.get_user_subscription(token, user_id)
        override_row = client.get_entitlement_override(token, user_id)
        dev_rows = devices if devices is not None else client.list_devices(token)
        active_cnt = sum(1 for d in dev_rows if str(d.get("status") or "").upper() == "ACTIVE")
        revoked_cnt = sum(1 for d in dev_rows if str(d.get("status") or "").upper() == "REVOKED")
        entitlement = resolve_user_entitlements(
            subscription_row=sub_row,
            active_device_count=active_cnt,
            revoked_device_count=revoked_cnt,
            override_row=override_row,
            catalog=catalog,
            enforcement_mode=client.config.billing_enforcement_mode,
            phase6a_tables_deployed=bool(db_plans),
        )
        return entitlement, catalog

    def _check_billing_runtime_gate(
        cfg: CloudConfig, operation: str = "lifecycle"
    ) -> Optional[Tuple[Response, int]]:
        """
        Phase 6D centralized fail-closed dual-mode + emergency kill-switch guard.
        - production: permanently rejects test mode; live mode requires explicit RAZORPAY_LIVE_MODE_ENABLED=true.
        - staging/development: permanently rejects live mode; test mode requires explicit RAZORPAY_TEST_MODE_ENABLED=true.
        - emergency kill switch blocks ONLY `new_checkout` while preserving verify/failure/cancel/reconcile.
        """
        if cfg.billing_environment == "production":
            if cfg._test_mode_requested_in_production:
                return (
                    jsonify(
                        {
                            "error": "Test-mode payments are permanently blocked in production environments.",
                            "error_code": "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION",
                        }
                    ),
                    403,
                )
            if not cfg.razorpay_live_mode_enabled:
                return (
                    jsonify(
                        {
                            "error": "Live Razorpay payments are currently disabled in production.",
                            "error_code": "LIVE_PAYMENTS_DISABLED",
                        }
                    ),
                    503,
                )
        else:
            if cfg._live_mode_requested_outside_production:
                return (
                    jsonify(
                        {
                            "error": "Live Razorpay payments are permanently blocked in staging and development environments.",
                            "error_code": "LIVE_PAYMENTS_BLOCKED_OUTSIDE_PRODUCTION",
                        }
                    ),
                    403,
                )
            if not cfg.razorpay_test_mode_enabled:
                return (
                    jsonify(
                        {
                            "error": "Razorpay test-mode payments are disabled in this environment.",
                            "error_code": "PAYMENTS_DISABLED",
                        }
                    ),
                    503,
                )
        if operation == "new_checkout" and cfg.billing_emergency_kill_switch:
            return (
                jsonify(
                    {
                        "error": (
                            "New subscription purchases are temporarily paused by the operator. "
                            "Existing subscription management, cancellations, renewals, and reconciliation remain operational."
                        ),
                        "error_code": "BILLING_CHECKOUT_PAUSED",
                    }
                ),
                503,
            )
        return None

    @bp.route("/cloud/billing", methods=["GET"])
    @cloud_login_required(api=False)
    def cloud_billing_page():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        cfg = _get_client().config
        return render_template(
            "cloud_billing.html",
            user=auth_session["user"],
            active_nav="billing",
            page_title="Billing & Plan",
            plans=ordered_plans(load_plan_catalog()),
            payment_mode=cfg.payment_mode,
            razorpay_test_mode_enabled=bool(cfg.payment_mode == "test"),
            razorpay_live_mode_enabled=bool(cfg.payment_mode == "live"),
            payments_active=bool(cfg.payments_active),
            new_checkouts_allowed=bool(cfg.new_checkouts_allowed),
            billing_emergency_kill_switch=bool(cfg.billing_emergency_kill_switch),
        )

    @bp.route("/api/cloud/billing", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_billing():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        token = auth_session["access_token"]
        user_id = auth_session["user"]["id"]
        client = _get_client()
        cfg = client.config
        try:
            devices = client.list_devices(token)
            entitlement, catalog = _resolve_account_entitlements(token, user_id, devices=devices)
            payment_mode = cfg.payment_mode
            rzp_live_enabled = payment_mode == "live"
            rzp_test_enabled = payment_mode == "test"
            payments_active = cfg.payments_active
            # Best-effort lazy reconciliation when overdue or in active retry state (rate-limited;
            # remains active even if emergency checkout kill switch is engaged)
            sub_info = entitlement.get("subscription") or {}
            if payments_active and sub_info.get("needs_reconciliation"):
                allowed_rec, _ = _check_rate_limit(
                    "billing_auto_reconcile", limit=1, window_seconds=300, subject=user_id
                )
                if allowed_rec:
                    try:
                        client.reconcile_razorpay_subscription(token)
                        entitlement, catalog = _resolve_account_entitlements(
                            token, user_id, devices=devices
                        )
                    except SupabaseError:
                        pass
            audit_logs = client.list_subscription_audit_logs(token, limit=15)
            raw_txs = client.list_payment_transactions(token, limit=25)
            payment_transactions = [format_payment_transaction_for_ui(tx) for tx in raw_txs]
            raw_refunds = client.list_payment_refunds(token, limit=30)
            payment_refunds = [format_payment_refund_for_ui(r) for r in raw_refunds]
            raw_disputes = client.list_payment_disputes(token, limit=30)
            payment_disputes = [format_payment_dispute_for_ui(d) for d in raw_disputes]
            raw_notifs = client.list_billing_notifications(token, limit=20)
            notifications = [format_billing_notification_for_ui(n) for n in raw_notifs]
            unread_notif_count = sum(1 for n in notifications if not n.get("is_read"))
            cur_plan = catalog.get(entitlement["plan_code"], catalog["FREE"])
            capacity_est = estimate_plan_storage_and_capacity(cur_plan)
            upgrade_quote = (
                build_upgrade_quote(entitlement, catalog, payment_mode=payment_mode)
                if entitlement.get("plan_code") != "BUSINESS"
                else None
            )
            if rzp_live_enabled:
                provider_label = "RAZORPAY_LIVE"
                notice_text = (
                    "Razorpay Live Billing active (INR) — new purchases are currently paused by operator kill switch; existing subscription management remains active."
                    if cfg.billing_emergency_kill_switch
                    else "Razorpay Live Billing active (INR). Subscriptions activate strictly after server-side HMAC signature and captured payment verification."
                )
            elif rzp_test_enabled:
                provider_label = "RAZORPAY_TEST"
                notice_text = (
                    "Razorpay Test Mode active — new test checkouts paused by emergency kill switch; existing lifecycle tools remain active."
                    if cfg.billing_emergency_kill_switch
                    else "Razorpay Test Mode active — test payments only, zero real money charged. Existing BETA_GRANDFATHERED PRO access is preserved."
                )
            else:
                provider_label = "DISABLED"
                notice_text = "Closed Beta — Mock billing preview only. No payment methods are stored and no charges are collected."

            return jsonify(
                {
                    "is_mock_billing": not payments_active,
                    "billing_environment": cfg.billing_environment,
                    "payment_mode": payment_mode,
                    "payments_enabled": rzp_live_enabled,
                    "payments_live_mode_enabled": rzp_live_enabled,
                    "payments_test_mode_enabled": rzp_test_enabled,
                    "payments_active": payments_active,
                    "new_checkouts_allowed": cfg.new_checkouts_allowed,
                    "emergency_checkout_kill_switch": bool(cfg.billing_emergency_kill_switch),
                    "payment_provider": provider_label,
                    "beta_complimentary_protected": bool(entitlement.get("beta_grandfathered")),
                    "mock_notice": notice_text,
                    "entitlement": entitlement,
                    "plans": ordered_plans(catalog),
                    "capacity_estimate": capacity_est,
                    "upgrade_quote": upgrade_quote,
                    "payment_transactions": payment_transactions,
                    "payment_refunds": payment_refunds,
                    "payment_disputes": payment_disputes,
                    "notifications": notifications,
                    "unread_notification_count": unread_notif_count,
                    "mock_invoices": [],
                    "audit_logs": audit_logs,
                }
            )
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/billing/checkout/create", methods=["POST"])
    @cloud_login_required(api=True)
    def api_cloud_billing_checkout_create():
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        client = _get_client()
        gate_err = _check_billing_runtime_gate(client.config, operation="new_checkout")
        if gate_err is not None:
            return gate_err
        user_id = auth_session["user"]["id"]
        allowed, retry_after = _check_rate_limit(
            "billing_checkout_create", limit=10, window_seconds=60, subject=user_id
        )
        if not allowed:
            return (
                jsonify({"error": "Too many checkout requests. Please wait briefly before retrying."}),
                429,
                {"Retry-After": str(retry_after)},
            )
        raw_json = request.get_json(silent=True)
        body = raw_json if isinstance(raw_json, dict) else {}
        try:
            plan_code = validate_paid_plan_code(str(body.get("plan_code") or ""))
        except ValueError as exc:
            return jsonify({"error": str(exc), "error_code": "INVALID_PLAN_CODE"}), 400

        token = auth_session["access_token"]
        expected_mode = client.config.payment_mode
        try:
            entitlement, _ = _resolve_account_entitlements(token, user_id)
            if entitlement.get("beta_grandfathered") and plan_code == "PRO":
                return (
                    jsonify(
                        {
                            "error": "Your account already includes complimentary Closed Beta PRO access. No payment is required for PRO.",
                            "error_code": "BETA_ALREADY_HAS_COMPLIMENTARY_PRO",
                        }
                    ),
                    409,
                )
            checkout = client.create_razorpay_subscription(token, plan_code)
            try:
                validate_razorpay_key_id(str(checkout.get("key_id") or ""), expected_mode=expected_mode)
            except ValueError as key_exc:
                err_code = (
                    "TEST_KEY_FORBIDDEN_IN_PRODUCTION"
                    if expected_mode == "live"
                    else "LIVE_PAYMENTS_FORBIDDEN"
                )
                return (
                    jsonify(
                        {
                            "error": str(key_exc),
                            "error_code": err_code,
                        }
                    ),
                    403,
                )
            return jsonify(checkout), (200 if checkout.get("reused_existing") else 201)
        except SupabaseError as exc:
            return (
                jsonify({"error": exc.message, "error_code": exc.error_code or "CHECKOUT_CREATE_FAILED"}),
                exc.status_code,
            )

    @bp.route("/api/cloud/billing/checkout/verify", methods=["POST"])
    @cloud_login_required(api=True)
    def api_cloud_billing_checkout_verify():
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        client = _get_client()
        gate_err = _check_billing_runtime_gate(client.config, operation="lifecycle")
        if gate_err is not None:
            return gate_err
        user_id = auth_session["user"]["id"]
        allowed, retry_after = _check_rate_limit(
            "billing_checkout_verify", limit=15, window_seconds=60, subject=user_id
        )
        if not allowed:
            return (
                jsonify({"error": "Too many payment verification attempts. Please retry shortly."}),
                429,
                {"Retry-After": str(retry_after)},
            )
        raw_json = request.get_json(silent=True)
        body = raw_json if isinstance(raw_json, dict) else {}
        payment_id = str(body.get("razorpay_payment_id") or "").strip()
        subscription_id = str(body.get("razorpay_subscription_id") or "").strip()
        signature = str(body.get("razorpay_signature") or "").strip()
        if not (
            is_valid_razorpay_payment_id(payment_id)
            and is_valid_razorpay_subscription_id(subscription_id)
            and is_valid_hex_sha256(signature)
        ):
            return (
                jsonify(
                    {
                        "error": "Valid razorpay_payment_id, razorpay_subscription_id, and 64-char hex razorpay_signature are required.",
                        "error_code": "MISSING_OR_INVALID_VERIFICATION_FIELDS",
                    }
                ),
                400,
            )
        try:
            result = client.verify_razorpay_payment(
                auth_session["access_token"],
                razorpay_payment_id=payment_id,
                razorpay_subscription_id=subscription_id,
                razorpay_signature=signature,
            )
            return jsonify(result), 200
        except SupabaseError as exc:
            return (
                jsonify({"error": exc.message, "error_code": exc.error_code or "PAYMENT_VERIFICATION_FAILED"}),
                exc.status_code,
            )

    @bp.route("/api/cloud/billing/checkout/failure", methods=["POST"])
    @cloud_login_required(api=True)
    def api_cloud_billing_checkout_failure():
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        client = _get_client()
        gate_err = _check_billing_runtime_gate(client.config, operation="lifecycle")
        if gate_err is not None:
            return gate_err
        user_id = auth_session["user"]["id"]
        allowed, retry_after = _check_rate_limit(
            "billing_checkout_failure", limit=20, window_seconds=60, subject=user_id
        )
        if not allowed:
            return (
                jsonify({"error": "Too many failure reports. Please retry shortly."}),
                429,
                {"Retry-After": str(retry_after)},
            )
        raw_json = request.get_json(silent=True)
        body = raw_json if isinstance(raw_json, dict) else {}
        subscription_id = str(body.get("razorpay_subscription_id") or "").strip()
        if not is_valid_razorpay_subscription_id(subscription_id):
            return jsonify({"error": "Valid razorpay_subscription_id is required."}), 400
        try:
            result = client.record_razorpay_payment_failure(
                auth_session["access_token"],
                razorpay_subscription_id=subscription_id,
                razorpay_payment_id=str(body.get("razorpay_payment_id") or "").strip(),
                error_code=str(body.get("error_code") or "CHECKOUT_PAYMENT_FAILED").strip()[:80],
                error_description=str(body.get("error_description") or "").strip()[:300],
            )
            return jsonify(result), 200
        except SupabaseError as exc:
            return (
                jsonify({"error": exc.message, "error_code": exc.error_code or "FAILURE_RECORD_ERROR"}),
                exc.status_code,
            )

    @bp.route("/api/cloud/billing/subscription/cancel", methods=["POST"])
    @cloud_login_required(api=True)
    def api_cloud_billing_subscription_cancel():
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        client = _get_client()
        gate_err = _check_billing_runtime_gate(client.config, operation="lifecycle")
        if gate_err is not None:
            return gate_err
        user_id = auth_session["user"]["id"]
        allowed, retry_after = _check_rate_limit(
            "billing_subscription_cancel", limit=5, window_seconds=300, subject=user_id
        )
        if not allowed:
            return (
                jsonify({"error": "Too many cancellation requests. Please retry shortly."}),
                429,
                {"Retry-After": str(retry_after)},
            )
        raw_json = request.get_json(silent=True)
        body = raw_json if isinstance(raw_json, dict) else {}
        if body.get("confirm_cancel") is not True:
            return (
                jsonify(
                    {
                        "error": "Explicit user confirmation (confirm_cancel=true) is required to cancel.",
                        "error_code": "CONFIRMATION_REQUIRED",
                    }
                ),
                400,
            )
        reason = str(body.get("reason") or "").strip()[:200]
        try:
            result = client.cancel_razorpay_subscription(
                auth_session["access_token"],
                confirm_cancel=True,
                reason=reason,
            )
            return jsonify(result), 200
        except SupabaseError as exc:
            return (
                jsonify({"error": exc.message, "error_code": exc.error_code or "SUBSCRIPTION_CANCEL_ERROR"}),
                exc.status_code,
            )

    @bp.route("/api/cloud/billing/subscription/reconcile", methods=["POST"])
    @cloud_login_required(api=True)
    def api_cloud_billing_subscription_reconcile():
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        client = _get_client()
        gate_err = _check_billing_runtime_gate(client.config, operation="lifecycle")
        if gate_err is not None:
            return gate_err
        user_id = auth_session["user"]["id"]
        allowed, retry_after = _check_rate_limit(
            "billing_subscription_reconcile", limit=6, window_seconds=300, subject=user_id
        )
        if not allowed:
            return (
                jsonify({"error": "Too many billing sync requests. Please wait a few minutes."}),
                429,
                {"Retry-After": str(retry_after)},
            )
        try:
            result = client.reconcile_razorpay_subscription(auth_session["access_token"])
            return jsonify(result), 200
        except SupabaseError as exc:
            return (
                jsonify({"error": exc.message, "error_code": exc.error_code or "RECONCILIATION_ERROR"}),
                exc.status_code,
            )

    @bp.route("/api/cloud/billing/notifications/<notification_id>/read", methods=["POST"])
    @cloud_login_required(api=True)
    def api_cloud_billing_notification_read(notification_id: str):
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        if not _UUID_RE.match(str(notification_id or "").strip()):
            return jsonify({"error": "Invalid notification identifier."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        user_id = auth_session["user"]["id"]
        allowed, retry_after = _check_rate_limit(
            "billing_notif_read", limit=30, window_seconds=60, subject=user_id
        )
        if not allowed:
            return (
                jsonify({"error": "Too many requests."}),
                429,
                {"Retry-After": str(retry_after)},
            )
        client = _get_client()
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        try:
            updated = client.mark_billing_notification_read(
                auth_session["access_token"], notification_id.strip(), now_iso
            )
            if not updated:
                return jsonify({"error": "Notification not found."}), 404
            return jsonify({"ok": True, "id": updated.get("id"), "read_at": updated.get("read_at")}), 200
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/billing/upgrade-quote", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_billing_upgrade_quote():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        user_id = auth_session["user"]["id"]
        allowed, retry_after = _check_rate_limit(
            "billing_upgrade_quote", limit=20, window_seconds=60, subject=user_id
        )
        if not allowed:
            return (
                jsonify({"error": "Too many requests."}),
                429,
                {"Retry-After": str(retry_after)},
            )
        try:
            entitlement, catalog = _resolve_account_entitlements(
                auth_session["access_token"], user_id
            )
            return jsonify(
                build_upgrade_quote(
                    entitlement,
                    catalog,
                    payment_mode=_get_client().config.payment_mode,
                )
            ), 200
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/billing/preview-change", methods=["POST"])
    @cloud_login_required(api=True)
    def api_cloud_billing_preview_change():
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        raw_json = request.get_json(silent=True)
        body = raw_json if isinstance(raw_json, dict) else {}
        raw_target = body.get("target_plan_code")
        if raw_target is None and request.form:
            raw_target = request.form.get("target_plan_code")
        target_plan = str(raw_target or "").strip().upper()
        if not target_plan:
            return jsonify({"error": "target_plan_code is required."}), 400
        try:
            entitlement, catalog = _resolve_account_entitlements(
                auth_session["access_token"], auth_session["user"]["id"]
            )
            preview = build_plan_change_preview(entitlement, target_plan, catalog=catalog)
            return jsonify(preview)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/billing/subscription", methods=["POST", "PUT", "PATCH", "DELETE"])
    @cloud_login_required(api=True)
    def api_cloud_billing_subscription_blocked():
        return (
            jsonify(
                {
                    "error": "Direct subscription or entitlement modification by customer clients is forbidden.",
                    "error_code": "SUBSCRIPTION_SELF_MUTATION_FORBIDDEN",
                }
            ),
            403,
        )

    @bp.route("/cloud/onboarding", methods=["GET"])
    @cloud_login_required(api=False)
    def cloud_onboarding_page():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        _, bundle_sha256, _ = build_windows_agent_bundle()
        return render_template(
            "cloud_onboarding.html",
            user=auth_session["user"],
            active_nav="onboarding",
            page_title="Device Onboarding",
            bundle_sha256=bundle_sha256,
            bundle_version=AGENT_BUNDLE_VERSION,
        )

    @bp.route("/api/cloud/onboarding/status", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_onboarding_status():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        token = auth_session["access_token"]
        client = _get_client()
        try:
            devices = client.list_devices(token)
            active_devices = [d for d in devices if str(d.get("status") or "").upper() == "ACTIVE"]
            tr = resolve_time_range("24h")
            recent_batches = client.list_telemetry_batches(
                token, since_iso=tr["since_iso"], limit=30
            )
            overview = build_fleet_overview(
                devices=devices, recent_batches=recent_batches, recent_incidents=[]
            )
            online_count = overview["connectivity_counts"]["online"]
            has_telemetry = len(recent_batches) > 0
            return jsonify(
                {
                    "account_verified": bool(auth_session["user"].get("email_confirmed_at")),
                    "user_email": auth_session["user"].get("email", ""),
                    "total_devices": len(devices),
                    "active_devices": len(active_devices),
                    "online_devices": online_count,
                    "has_telemetry": has_telemetry,
                    "onboarding_complete": len(active_devices) > 0 and has_telemetry,
                    "devices": overview["devices"][:5],
                    "supabase_url": client.config.supabase_url if client.config.is_configured else "",
                    "download_url": "/download/windows-agent-bundle.zip",
                    "checksum_url": "/download/windows-agent-bundle.sha256",
                }
            )
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    # ------------------------------------------------------------------
    # Protected Cloud Customer JSON API (/api/cloud/*)
    # Every call uses the authenticated user's JWT so Supabase RLS enforces isolation.
    # Never exposes device secrets, secret hashes, JWTs, or private env vars.
    # ------------------------------------------------------------------

    @bp.route("/api/cloud/me", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_me():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        user = auth_session["user"]
        profile = None
        try:
            profile = _get_client().get_profile(auth_session["access_token"], user["id"])
        except SupabaseError:
            profile = None
        return jsonify({"user": user, "profile": profile})

    @bp.route("/api/cloud/account", methods=["POST", "PATCH"])
    @cloud_login_required(api=True)
    def api_cloud_update_account():
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        body = request.get_json(silent=True) or {}
        if any(k in body for k in _FORBIDDEN_SELF_MUTATION_FIELDS):
            return (
                jsonify(
                    {
                        "error": "Subscription plan, status, and entitlement fields cannot be modified from account settings.",
                        "error_code": "SUBSCRIPTION_TAMPERING_REJECTED",
                    }
                ),
                403,
            )
        display_name = str(body.get("display_name") or "").strip()[:120]
        try:
            updated = _get_client().update_profile_display_name(
                auth_session["access_token"],
                auth_session["user"]["id"],
                display_name,
            )
            if updated:
                session[SESSION_KEY]["user"]["display_name"] = updated.get(
                    "display_name", display_name
                )
                session.modified = True
            return jsonify({"profile": updated, "user": session[SESSION_KEY]["user"]})
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/overview", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_overview():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        token = auth_session["access_token"]
        client = _get_client()
        try:
            devices = client.list_devices(token)
            # Fetch recent telemetry batches (last 24h, bounded limit for Free-tier efficiency)
            tr = resolve_time_range("24h")
            recent_batches = client.list_telemetry_batches(
                token, since_iso=tr["since_iso"], limit=120
            )
            recent_incidents, total_incidents = client.list_incidents_paginated(
                token, limit=25, offset=0
            )
            overview = build_fleet_overview(
                devices=devices,
                recent_batches=recent_batches,
                recent_incidents=recent_incidents,
                total_incidents_count=total_incidents,
            )
            return jsonify(overview)
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/devices", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_devices():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        token = auth_session["access_token"]
        client = _get_client()

        q = (request.args.get("q") or "").strip().lower()
        reg_filter = (request.args.get("registration") or "ALL").strip().upper()
        conn_filter = (request.args.get("connectivity") or "ALL").strip().upper()

        try:
            devices = client.list_devices(token)
            tr = resolve_time_range("24h")
            recent_batches = client.list_telemetry_batches(
                token, since_iso=tr["since_iso"], limit=120
            )
            overview = build_fleet_overview(
                devices=devices, recent_batches=recent_batches, recent_incidents=[]
            )
            enriched = overview["devices"]

            filtered: List[Dict[str, Any]] = []
            for d in enriched:
                if reg_filter != "ALL" and d["registration_status"] != reg_filter:
                    continue
                if conn_filter != "ALL":
                    if conn_filter == "OFFLINE":
                        if d["connectivity_status"] not in ("OFFLINE", "NEVER_SEEN"):
                            continue
                    elif d["connectivity_status"] != conn_filter:
                        continue
                if q:
                    haystack = " ".join(
                        [
                            str(d.get("label") or ""),
                            str(d.get("agent_device_id") or ""),
                            str(d.get("os_family") or ""),
                            str(d.get("os_release") or ""),
                            str(d.get("architecture") or ""),
                        ]
                    ).lower()
                    if q not in haystack:
                        continue
                filtered.append(d)

            return jsonify(
                {
                    "devices": filtered,
                    "registration_counts": overview["registration_counts"],
                    "connectivity_counts": overview["connectivity_counts"],
                }
            )
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/devices/<device_id>", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_device_detail(device_id: str):
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        token = auth_session["access_token"]
        client = _get_client()
        try:
            device = client.get_device(token, device_id)
            if not device:
                return jsonify({"error": "Device not found."}), 404

            recent_batches = client.list_telemetry_batches(
                token, device_id=device_id, limit=60
            )
            latest_batch = recent_batches[0] if recent_batches else None
            enriched = classify_device_status(device, latest_batch=latest_batch)

            credentials = client.list_device_credentials(token, device_id=device_id)
            incidents, total_incidents = client.list_incidents_paginated(
                token, device_id=device_id, limit=15, offset=0
            )
            freshness = classify_telemetry_freshness(recent_batches)

            return jsonify(
                {
                    "device": enriched,
                    "credentials": credentials,
                    "recent_incidents": incidents,
                    "total_incidents": total_incidents,
                    "telemetry_freshness": freshness,
                }
            )
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/devices/<device_id>/rename", methods=["POST", "PATCH"])
    @cloud_login_required(api=True)
    def api_rename_device(device_id: str):
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        token = auth_session["access_token"]
        client = _get_client()

        body = request.get_json(silent=True) or {}
        new_label = str(body.get("label") or "").strip()
        if not new_label or len(new_label) > 120:
            return (
                jsonify({"error": "Device name must be between 1 and 120 characters."}),
                400,
            )

        try:
            existing = client.get_device(token, device_id)
            if not existing:
                return jsonify({"error": "Device not found."}), 404
            if str(existing.get("status") or "").upper() == "REVOKED":
                return (
                    jsonify({"error": "Revoked devices cannot be modified."}),
                    403,
                )
            updated = client.rename_device(token, device_id, new_label)
            if not updated:
                return jsonify({"error": "Unable to rename device."}), 403
            return jsonify({"device": updated})
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/pairing-codes", methods=["POST"])
    @cloud_login_required(api=True)
    def api_create_pairing_code():
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        allowed, retry_after = _check_rate_limit(
            "pairing_code_create",
            limit=20,
            window_seconds=60,
            subject=auth_session["user"].get("id") or _client_ip_key(),
        )
        if not allowed:
            resp = jsonify({"error": "Pairing code creation rate limit exceeded. Wait a minute before generating another code."})
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            return resp
        body = request.get_json(silent=True) or {}
        label = str(body.get("label") or "Workstation").strip()[:120] or "Workstation"
        ttl = max(1, min(30, int(body.get("ttl_minutes") or 10)))
        target_device_id = body.get("target_device_id")
        try:
            # Phase 6A: Enforce active-device quota server-side on new device enrollments
            if not target_device_id:
                entitlement, _ = _resolve_account_entitlements(
                    auth_session["access_token"], auth_session["user"]["id"]
                )
                if not entitlement["usage"]["can_enroll_new_device"]:
                    return (
                        jsonify(
                            {
                                "error": (
                                    f"Active device limit reached ({entitlement['usage']['active_devices']}/"
                                    f"{entitlement['usage']['max_active_devices']} on {entitlement['plan_name']} plan). "
                                    "Revoke an unused device or upgrade your plan to add another workstation."
                                ),
                                "error_code": "DEVICE_QUOTA_EXCEEDED",
                                "plan_code": entitlement["plan_code"],
                                "active_devices": entitlement["usage"]["active_devices"],
                                "max_active_devices": entitlement["usage"]["max_active_devices"],
                            }
                        ),
                        403,
                    )
            result = _get_client().create_pairing_code(
                access_token=auth_session["access_token"],
                label=label,
                ttl_minutes=ttl,
                target_device_id=target_device_id,
            )
            return jsonify(result), 201
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/devices/<device_id>/revoke", methods=["POST"])
    @cloud_login_required(api=True)
    def api_revoke_device(device_id: str):
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        body = request.get_json(silent=True) or {}
        reason = str(body.get("reason") or "Revoked by account owner").strip()[:200]
        try:
            result = _get_client().revoke_device(
                access_token=auth_session["access_token"],
                device_id=device_id,
                reason=reason,
            )
            return jsonify(result)
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/devices/<device_id>/rotate", methods=["POST"])
    @cloud_login_required(api=True)
    def api_rotate_device(device_id: str):
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        body = request.get_json(silent=True) or {}
        mode = str(body.get("mode") or "pairing_code").strip()
        if mode not in ("pairing_code", "direct"):
            mode = "pairing_code"
        try:
            result = _get_client().rotate_device_credentials(
                access_token=auth_session["access_token"],
                device_id=device_id,
                mode=mode,
            )
            return jsonify(result)
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    def _normalize_date_bound(raw: Optional[str], end_of_day: bool = False) -> Optional[str]:
        if not raw:
            return None
        val = str(raw).strip()
        if not val:
            return None
        if len(val) == 10 and val[4] == "-" and val[7] == "-":
            val = f"{val}T23:59:59Z" if end_of_day else f"{val}T00:00:00Z"
        ts = parse_iso_utc(val)
        return epoch_to_iso_utc(ts) if ts is not None else None

    def _load_owned_incident_reconstruction(
        token: str, incident_id: str
    ) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        client = _get_client()
        detail = client.get_incident_detail(
            access_token=token,
            incident_id=incident_id,
        )
        if not detail or is_simulated_incident_record(detail.get("incident")):
            return None

        inc = detail.get("incident") or {}
        dev_id = str(inc.get("device_id") or "")
        device = client.get_device(token, dev_id) if dev_id else None
        reconstruction = build_cloud_incident_reconstruction(
            incident=inc,
            events=detail.get("events") or [],
            snapshot=detail.get("snapshot") or {},
            device=device,
        )
        if not reconstruction:
            return None
        return detail, reconstruction

    @bp.route("/api/cloud/incidents", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_incidents():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        token = auth_session["access_token"]
        client = _get_client()

        device_id = (request.args.get("device_id") or "").strip() or None
        severity = (request.args.get("severity") or "").strip() or None
        verification = (request.args.get("verification") or "").strip() or None
        classification = (request.args.get("classification") or "").strip() or None
        search_q = (request.args.get("q") or "").strip() or None
        date_from = _normalize_date_bound(request.args.get("date_from"), end_of_day=False)
        date_to = _normalize_date_bound(request.args.get("date_to"), end_of_day=True)

        page = max(1, request.args.get("page", default=1, type=int))
        # Support both Phase 2 `?limit=` and Phase 3/4 `?page_size=`
        raw_page_size = request.args.get("page_size", type=int) or request.args.get(
            "limit", default=20, type=int
        )
        page_size = max(1, min(100, raw_page_size))
        offset = (page - 1) * page_size

        try:
            devices = client.list_devices(token)
            label_map = {str(d["id"]): str(d.get("label") or "Workstation") for d in devices}
            incidents, total = client.list_incidents_paginated(
                access_token=token,
                device_id=device_id,
                severity=severity,
                verification=verification,
                classification=classification,
                date_from=date_from,
                date_to=date_to,
                search=search_q,
                limit=page_size,
                offset=offset,
            )
            enriched = []
            for inc in incidents:
                if is_simulated_incident_record(inc):
                    continue
                row = dict(inc)
                row["device_label"] = label_map.get(
                    str(inc.get("device_id") or ""), "Unknown Device"
                )
                enriched.append(row)
            return jsonify(
                {
                    "incidents": enriched,
                    "pagination": _pagination_meta(page, page_size, total),
                    "filters": {
                        "device_id": device_id or "",
                        "severity": (severity or "ALL").upper(),
                        "verification": (verification or "ALL").upper(),
                        "classification": (classification or "ALL").upper(),
                        "q": search_q or "",
                        "date_from": date_from or "",
                        "date_to": date_to or "",
                    },
                }
            )
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/incidents/<incident_id>", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_incident_detail(incident_id: str):
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        token = auth_session["access_token"]
        user_id = auth_session["user"]["id"]
        try:
            loaded = _load_owned_incident_reconstruction(token, incident_id)
            if not loaded:
                return jsonify({"error": "Incident not found."}), 404
            detail, reconstruction = loaded
            entitlement, _ = _resolve_account_entitlements(token, user_id)
            tm_allowed = bool(entitlement["features"]["cloud_time_machine"])
            pdf_allowed = bool(entitlement["features"]["forensic_pdf_export"])
            json_allowed = bool(entitlement["features"]["forensic_json_export"])

            safe_snapshot = strip_sensitive_fields(detail.get("snapshot") or {})
            safe_snapshot["window_seconds"] = reconstruction["window"]["window_seconds"]
            safe_snapshot["sample_count"] = reconstruction["coverage"]["recorded_samples"]
            if reconstruction["snapshot_meta"].get("cpu_peak") is not None:
                safe_snapshot["cpu_peak"] = reconstruction["snapshot_meta"]["cpu_peak"]
            if reconstruction["snapshot_meta"].get("memory_peak") is not None:
                safe_snapshot["memory_peak"] = reconstruction["snapshot_meta"]["memory_peak"]
            if reconstruction["snapshot_meta"].get("disk_peak") is not None:
                safe_snapshot["disk_peak"] = reconstruction["snapshot_meta"]["disk_peak"]

            if tm_allowed:
                safe_snapshot["telemetry_series"] = reconstruction["telemetry_series"]
                safe_snapshot["relationship_map"] = reconstruction["relationship_map"]
                recon_payload = reconstruction
            else:
                # FREE plan: preserve basic incident summary metadata while locking 5-minute Time Machine playback
                safe_snapshot["telemetry_series"] = []
                safe_snapshot["relationship_map"] = {"nodes": [], "edges": []}
                recon_payload = dict(reconstruction)
                recon_payload["telemetry_series"] = []
                recon_payload["relationship_map"] = {"nodes": [], "edges": []}
                recon_payload["time_machine_locked"] = True

            return jsonify(
                {
                    "reconstruction_engine_version": reconstruction.get("engine_version", "4.2"),
                    "incident": reconstruction["incident"],
                    "events": reconstruction["timeline"],
                    "snapshot": safe_snapshot,
                    "device": reconstruction["device"],
                    "device_label": reconstruction["device"]["label"],
                    "timestamps": reconstruction["timestamps"],
                    "reconstruction": recon_payload,
                    "entitlement": {
                        "plan_code": entitlement["plan_code"],
                        "cloud_time_machine": tm_allowed,
                        "forensic_pdf_export": pdf_allowed,
                        "forensic_json_export": json_allowed,
                        "time_machine_locked": not tm_allowed,
                        "upgrade_required_plan": None if tm_allowed else "PRO",
                    },
                    "report_urls": {
                        "json": f"/api/cloud/incidents/{incident_id}/report.json" if json_allowed else None,
                        "pdf": f"/api/cloud/incidents/{incident_id}/report.pdf" if pdf_allowed else None,
                    },
                }
            )
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/incidents/<incident_id>/report.json", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_incident_report_json(incident_id: str):
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        token = auth_session["access_token"]
        user_id = auth_session["user"]["id"]
        try:
            entitlement, _ = _resolve_account_entitlements(token, user_id)
            if not entitlement["features"]["forensic_json_export"]:
                return (
                    jsonify(
                        {
                            "error": "Forensic JSON report export requires Pro or Business plan.",
                            "error_code": "FEATURE_LOCKED",
                            "feature": "forensic_json_export",
                            "plan_code": entitlement["plan_code"],
                            "required_plan": "PRO",
                        }
                    ),
                    403,
                )
            loaded = _load_owned_incident_reconstruction(token, incident_id)
            if not loaded:
                return jsonify({"error": "Incident not found."}), 404
            _, reconstruction = loaded
            report = build_forensic_json_report(reconstruction)
            filename = make_report_filename(reconstruction["incident"], "json")
            body = json.dumps(report, indent=2, ensure_ascii=True).encode("utf-8")
            resp = Response(body, status=200, mimetype="application/json")
            resp.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
            return resp
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/incidents/<incident_id>/report.pdf", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_incident_report_pdf(incident_id: str):
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        token = auth_session["access_token"]
        user_id = auth_session["user"]["id"]
        try:
            entitlement, _ = _resolve_account_entitlements(token, user_id)
            if not entitlement["features"]["forensic_pdf_export"]:
                return (
                    jsonify(
                        {
                            "error": "Forensic PDF report export requires Pro or Business plan.",
                            "error_code": "FEATURE_LOCKED",
                            "feature": "forensic_pdf_export",
                            "plan_code": entitlement["plan_code"],
                            "required_plan": "PRO",
                        }
                    ),
                    403,
                )
            loaded = _load_owned_incident_reconstruction(token, incident_id)
            if not loaded:
                return jsonify({"error": "Incident not found."}), 404
            _, reconstruction = loaded
            pdf_bytes = build_forensic_pdf_report(reconstruction)
            filename = make_report_filename(reconstruction["incident"], "pdf")
            resp = Response(pdf_bytes, status=200, mimetype="application/pdf")
            resp.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
            return resp
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/telemetry", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_telemetry():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        token = auth_session["access_token"]
        client = _get_client()

        device_id = request.args.get("device_id") or None
        range_key = request.args.get("range") or ""
        page = max(1, request.args.get("page", default=1, type=int))
        raw_page_size = request.args.get("page_size", type=int) or request.args.get(
            "limit", default=25, type=int
        )
        page_size = max(1, min(120, raw_page_size))
        offset = (page - 1) * page_size

        try:
            entitlement, _ = _resolve_account_entitlements(token, auth_session["user"]["id"])
            plan_max_days = int(entitlement["limits"]["telemetry_retention_days"])
            retention_days = min(client.config.retention_days, plan_max_days)
            if range_key.lower() == "retention":
                prof = client.get_profile(token, auth_session["user"]["id"])
                if prof and prof.get("retention_days"):
                    retention_days = min(int(prof["retention_days"]), plan_max_days)

            range_clamped = False
            if range_key:
                effective_key, clamped_days, range_clamped = clamp_time_range_days_for_plan(
                    range_key, entitlement
                )
                tr = resolve_time_range(effective_key, retention_days=min(retention_days, clamped_days))
                since_iso = tr["since_iso"]
                bucket_seconds = tr["bucket_seconds"]
                chart_limit = tr["query_limit"]
            else:
                tr = resolve_time_range("retention", retention_days=retention_days)
                since_iso = tr["since_iso"]
                bucket_seconds = 60
                chart_limit = max(page_size, 120)

            # Page of raw batches (for paginated table & Phase 2 compatibility)
            page_batches, total_count = client.list_telemetry_batches_paginated(
                access_token=token,
                device_id=device_id,
                since_iso=since_iso,
                limit=page_size,
                offset=offset,
            )

            # Chart series across the selected range (reuse page_batches when complete to save DB calls!)
            if page == 1 and len(page_batches) >= total_count:
                chart_source = page_batches
            else:
                chart_source = client.list_telemetry_batches(
                    access_token=token,
                    device_id=device_id,
                    since_iso=since_iso,
                    limit=chart_limit,
                )

            chart_series = downsample_telemetry_for_charts(
                chart_source, bucket_seconds=bucket_seconds
            )
            freshness = classify_telemetry_freshness(chart_source)

            return jsonify(
                {
                    "telemetry_batches": page_batches,
                    "chart_series": chart_series,
                    "freshness": freshness,
                    "time_range": {
                        "key": tr["range_key"] if range_key else "all",
                        "label": tr["label"] if range_key else "Recent Batches",
                        "since_iso": since_iso,
                        "bucket_seconds": bucket_seconds,
                        "plan_retention_days": plan_max_days,
                        "range_clamped": range_clamped,
                    },
                    "pagination": _pagination_meta(page, page_size, total_count),
                }
            )
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/storage", methods=["GET"])
    @cloud_login_required(api=True)
    def api_cloud_storage():
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        token = auth_session["access_token"]
        client = _get_client()
        try:
            profile = client.get_profile(token, auth_session["user"]["id"])
            counts = {
                "devices": client.count_table_rows(token, "devices"),
                "telemetry_batches": client.count_table_rows(token, "telemetry_batches"),
                "incidents": client.count_table_rows(token, "incidents"),
                "incident_snapshots": client.count_table_rows(token, "incident_snapshots"),
            }
            overview = estimate_storage_overview(
                counts,
                profile=profile,
                default_retention_days=client.config.retention_days,
            )
            if not current_app.config.get("IS_PUBLIC_CLOUD", False):
                overview["local_cloud_sync_enabled"] = CloudConfig.from_env(
                    load_dotenv=False
                ).cloud_sync_enabled
            else:
                overview["local_cloud_sync_enabled"] = None
            return jsonify(overview)
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    @bp.route("/api/cloud/retention", methods=["POST"])
    @cloud_login_required(api=True)
    def api_cloud_retention():
        if not _validate_csrf():
            return jsonify({"error": "Invalid CSRF token."}), 400
        auth_session = get_valid_cloud_session()
        assert auth_session is not None
        body = request.get_json(silent=True) or {}
        retention_days = max(1, min(90, int(body.get("retention_days") or 14)))
        incident_retention_days = max(
            7, min(365, int(body.get("incident_retention_days") or 90))
        )
        try:
            entitlement, _ = _resolve_account_entitlements(
                auth_session["access_token"], auth_session["user"]["id"]
            )
            retention_days = min(
                retention_days, int(entitlement["limits"]["telemetry_retention_days"])
            )
            incident_retention_days = min(
                incident_retention_days, int(entitlement["limits"]["incident_retention_days"])
            )
            result = _get_client().enforce_retention(
                access_token=auth_session["access_token"],
                retention_days=retention_days,
                incident_retention_days=incident_retention_days,
            )
            result["plan_code"] = entitlement["plan_code"]
            return jsonify(result)
        except SupabaseError as exc:
            return jsonify({"error": exc.message}), exc.status_code

    return bp
