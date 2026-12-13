import json
from typing import Any, Callable, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from cloud.config import CloudConfig

HttpResponse = Tuple[int, Dict[str, str], bytes]
HttpTransport = Callable[
    [str, str, Dict[str, str], Optional[bytes], float], HttpResponse
]


def is_opaque_supabase_key(key: str) -> bool:
    """
    Returns True for modern opaque Supabase API keys (`sb_publishable_*` / `sb_secret_*`).
    Opaque API keys MUST be sent via the `apikey` header and NEVER as `Authorization: Bearer`.
    """
    clean = str(key or "").strip()
    return clean.startswith(("sb_publishable_", "sb_secret_"))


class SupabaseError(Exception):
    def __init__(
        self,
        message: str,
        status_code: int = 500,
        error_code: str = "",
        payload: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.payload = payload or {}


def default_http_transport(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: Optional[bytes],
    timeout: float,
) -> HttpResponse:
    req = urllib.request.Request(url=url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), resp_headers, resp.read()
    except urllib.error.HTTPError as err:
        try:
            resp_headers = {
                k.lower(): v for k, v in (err.headers.items() if err.headers else [])
            }
            err_body = err.read()
        finally:
            err.close()
        return int(err.code), resp_headers, err_body
    except urllib.error.URLError as err:
        raise SupabaseError(
            f"Network error contacting cloud service: {err.reason}",
            status_code=503,
            error_code="NETWORK_UNREACHABLE",
        ) from err
    except TimeoutError as err:
        raise SupabaseError(
            "Timed out contacting cloud service.",
            status_code=504,
            error_code="NETWORK_TIMEOUT",
        ) from err


class SupabaseClient:
    """
    Zero-dependency Supabase Auth, PostgREST (RLS-scoped), and Edge Function client.
    Strictly uses SUPABASE_PUBLISHABLE_KEY + authenticated user JWTs or revocable device keys.
    Never uses or requires elevated service-role keys.
    """

    def __init__(
        self,
        config: Optional[CloudConfig] = None,
        transport: Optional[HttpTransport] = None,
    ) -> None:
        self.config = config or CloudConfig.from_env()
        self.transport: HttpTransport = transport or default_http_transport

    def _require_configured(self) -> None:
        if not self.config.is_configured:
            raise SupabaseError(
                "Supabase cloud configuration is missing. Configure SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY in .env.",
                status_code=503,
                error_code="CLOUD_NOT_CONFIGURED",
            )

    def _request_json(
        self,
        method: str,
        url: str,
        payload: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        require_config: bool = True,
    ) -> Tuple[int, Dict[str, str], Any]:
        if require_config:
            self._require_configured()

        req_headers: Dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": "DigitalBlackBox/2.0",
        }
        if self.config.supabase_publishable_key:
            req_headers["apikey"] = self.config.supabase_publishable_key
        if headers:
            req_headers.update(headers)

        body_bytes: Optional[bytes] = None
        if payload is not None:
            req_headers.setdefault("Content-Type", "application/json")
            body_bytes = json.dumps(payload).encode("utf-8")

        status, resp_headers, raw = self.transport(
            method, url, req_headers, body_bytes, self.config.request_timeout_seconds
        )
        parsed: Any = {}
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                parsed = {"raw": raw.decode("utf-8", errors="replace")}

        if status >= 400:
            msg = "Cloud request failed."
            code = ""
            if isinstance(parsed, dict):
                msg = str(
                    parsed.get("msg")
                    or parsed.get("error_description")
                    or parsed.get("message")
                    or parsed.get("error")
                    or msg
                )
                code = str(parsed.get("error_code") or parsed.get("code") or "")
            raise SupabaseError(
                msg,
                status_code=status,
                error_code=code,
                payload=parsed if isinstance(parsed, dict) else {},
            )

        return status, resp_headers, parsed

    # ------------------------------------------------------------------
    # Supabase Auth API (/auth/v1/*)
    # ------------------------------------------------------------------

    def sign_up(
        self,
        email: str,
        password: str,
        display_name: str = "",
        email_redirect_to: Optional[str] = None,
    ) -> Dict[str, Any]:
        url = f"{self.config.supabase_url}/auth/v1/signup"
        if email_redirect_to:
            url += "?" + urllib.parse.urlencode({"redirect_to": email_redirect_to})
        body: Dict[str, Any] = {
            "email": email.strip().lower(),
            "password": password,
            "data": {"display_name": display_name.strip()[:120]},
        }
        _, _, data = self._request_json("POST", url, payload=body)
        return data if isinstance(data, dict) else {}

    def sign_in_with_password(self, email: str, password: str) -> Dict[str, Any]:
        url = f"{self.config.supabase_url}/auth/v1/token?grant_type=password"
        body = {"email": email.strip().lower(), "password": password}
        _, _, data = self._request_json("POST", url, payload=body)
        return data if isinstance(data, dict) else {}

    def refresh_session(self, refresh_token: str) -> Dict[str, Any]:
        url = f"{self.config.supabase_url}/auth/v1/token?grant_type=refresh_token"
        _, _, data = self._request_json(
            "POST", url, payload={"refresh_token": refresh_token}
        )
        return data if isinstance(data, dict) else {}

    def sign_out(self, access_token: str) -> None:
        if not access_token:
            return
        url = f"{self.config.supabase_url}/auth/v1/logout"
        try:
            self._request_json(
                "POST",
                url,
                headers={"Authorization": f"Bearer {access_token}"},
            )
        except SupabaseError:
            # Local session is still cleared even if upstream token already expired
            pass

    def get_user(self, access_token: str) -> Dict[str, Any]:
        url = f"{self.config.supabase_url}/auth/v1/user"
        _, _, data = self._request_json(
            "GET",
            url,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        return data if isinstance(data, dict) else {}

    def reset_password_for_email(
        self, email: str, redirect_to: Optional[str] = None
    ) -> Dict[str, Any]:
        url = f"{self.config.supabase_url}/auth/v1/recover"
        if redirect_to:
            url += "?" + urllib.parse.urlencode({"redirect_to": redirect_to})
        _, _, data = self._request_json(
            "POST", url, payload={"email": email.strip().lower()}
        )
        return data if isinstance(data, dict) else {}

    def update_user_password(
        self, access_token: str, new_password: str
    ) -> Dict[str, Any]:
        url = f"{self.config.supabase_url}/auth/v1/user"
        _, _, data = self._request_json(
            "PUT",
            url,
            payload={"password": new_password},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        return data if isinstance(data, dict) else {}

    def resend_signup_verification(
        self, email: str, email_redirect_to: Optional[str] = None
    ) -> Dict[str, Any]:
        url = f"{self.config.supabase_url}/auth/v1/resend"
        if email_redirect_to:
            url += "?" + urllib.parse.urlencode({"redirect_to": email_redirect_to})
        _, _, data = self._request_json(
            "POST",
            url,
            payload={"type": "signup", "email": email.strip().lower()},
        )
        return data if isinstance(data, dict) else {}

    # ------------------------------------------------------------------
    # RLS-Scoped PostgREST Customer Queries (/rest/v1/*)
    # ------------------------------------------------------------------

    def _auth_headers(
        self, access_token: str, extra: Optional[Dict[str, str]] = None
    ) -> Dict[str, str]:
        clean_token = str(access_token or "").strip()
        if is_opaque_supabase_key(clean_token):
            raise ValueError(
                "Opaque Supabase API keys (sb_publishable_*/sb_secret_*) must be passed in the apikey header, never as Authorization Bearer."
            )
        headers = {"Authorization": f"Bearer {clean_token}"}
        if extra:
            headers.update(extra)
        return headers

    @staticmethod
    def _parse_content_range_total(
        resp_headers: Dict[str, str], fallback_len: int
    ) -> int:
        raw = resp_headers.get("content-range") or ""
        if "/" in raw:
            total_part = raw.rsplit("/", 1)[1].strip()
            if total_part.isdigit():
                return int(total_part)
        return fallback_len

    def get_profile(self, access_token: str, user_id: str) -> Optional[Dict[str, Any]]:
        query = urllib.parse.urlencode(
            {
                "id": f"eq.{user_id}",
                "select": "id,email,display_name,retention_days,incident_retention_days,max_incidents_per_device,created_at,updated_at",
            }
        )
        url = f"{self.config.supabase_url}/rest/v1/profiles?{query}"
        _, _, rows = self._request_json(
            "GET", url, headers=self._auth_headers(access_token)
        )
        if isinstance(rows, list) and rows:
            return rows[0]
        return None

    # ------------------------------------------------------------------
    # Phase 6A: Read-only RLS-scoped subscription & entitlement queries
    # Gracefully fall back ONLY on explicit pre-migration missing-table
    # errors (42P01 / PGRST205). All other errors raise so callers fail closed.
    # ------------------------------------------------------------------

    @staticmethod
    def _is_missing_phase6a_table_error(exc: SupabaseError) -> bool:
        code = str(exc.error_code or "").upper()
        msg = str(exc.message or "").lower()
        if code in ("42P01", "PGRST205"):
            return True
        if exc.status_code == 404 and (
            "schema cache" in msg
            or "does not exist" in msg
            or ("unhandled" in msg and "route" in msg)
            or "could not find the table" in msg
        ):
            return True
        if exc.status_code == 400 and "does not exist" in msg:
            return True
        return False

    @staticmethod
    def _is_missing_column_error(exc: SupabaseError) -> bool:
        code = str(exc.error_code or "").upper()
        msg = str(exc.message or "").lower()
        if code in ("42703", "PGRST204"):
            return True
        if exc.status_code == 400 and "column" in msg and "does not exist" in msg:
            return True
        return False

    def list_subscription_plans(self, access_token: str) -> List[Dict[str, Any]]:
        query = urllib.parse.urlencode(
            {
                "select": "plan_code,display_name,tagline,currency_code,price_monthly_minor,max_active_devices,telemetry_retention_days,incident_retention_days,max_incidents_per_device,cloud_time_machine_enabled,forensic_pdf_export_enabled,forensic_json_export_enabled,fleet_analytics_enabled,is_active,is_publicly_selectable,sort_order",
                "is_active": "eq.true",
                "order": "sort_order.asc",
            }
        )
        url = f"{self.config.supabase_url}/rest/v1/subscription_plans?{query}"
        try:
            _, _, rows = self._request_json(
                "GET", url, headers=self._auth_headers(access_token)
            )
            return rows if isinstance(rows, list) else []
        except SupabaseError as exc:
            if self._is_missing_phase6a_table_error(exc):
                return []
            raise

    def get_user_subscription(
        self, access_token: str, user_id: str
    ) -> Optional[Dict[str, Any]]:
        phase6c_select = (
            "owner_id,plan_code,status,beta_grandfathered,billing_provider,"
            "provider_status,current_period_start,current_period_end,next_billing_at,"
            "canceled_at,cancel_at_period_end,downgrade_target_plan_code,renewal_count,"
            "payment_retry_url,last_failure_code,last_failure_reason,"
            "superseded_cancel_status,last_reconciled_at,created_at,updated_at"
        )
        legacy_select = (
            "owner_id,plan_code,status,beta_grandfathered,billing_provider,"
            "current_period_start,current_period_end,cancel_at_period_end,"
            "downgrade_target_plan_code,created_at,updated_at"
        )
        for select_cols in (phase6c_select, legacy_select):
            query = urllib.parse.urlencode(
                {
                    "owner_id": f"eq.{user_id}",
                    "select": select_cols,
                    "limit": "1",
                }
            )
            url = f"{self.config.supabase_url}/rest/v1/user_subscriptions?{query}"
            try:
                _, _, rows = self._request_json(
                    "GET", url, headers=self._auth_headers(access_token)
                )
                if isinstance(rows, list) and rows:
                    return rows[0]
                return None
            except SupabaseError as exc:
                if select_cols == phase6c_select and self._is_missing_column_error(exc):
                    continue
                if self._is_missing_phase6a_table_error(exc):
                    return None
                raise
        return None

    def get_entitlement_override(
        self, access_token: str, user_id: str
    ) -> Optional[Dict[str, Any]]:
        query = urllib.parse.urlencode(
            {
                "owner_id": f"eq.{user_id}",
                "select": "owner_id,max_active_devices,telemetry_retention_days,incident_retention_days,max_incidents_per_device,cloud_time_machine_enabled,forensic_pdf_export_enabled,forensic_json_export_enabled,fleet_analytics_enabled,expires_at,updated_at",
                "limit": "1",
            }
        )
        url = f"{self.config.supabase_url}/rest/v1/subscription_entitlement_overrides?{query}"
        try:
            _, _, rows = self._request_json(
                "GET", url, headers=self._auth_headers(access_token)
            )
            if isinstance(rows, list) and rows:
                return rows[0]
            return None
        except SupabaseError as exc:
            if self._is_missing_phase6a_table_error(exc):
                return None
            raise

    def list_subscription_audit_logs(
        self, access_token: str, limit: int = 20
    ) -> List[Dict[str, Any]]:
        query = urllib.parse.urlencode(
            {
                "select": "id,owner_id,actor_type,action,previous_plan_code,new_plan_code,previous_status,new_status,created_at",
                "order": "created_at.desc",
                "limit": str(max(1, min(100, int(limit)))),
            }
        )
        url = f"{self.config.supabase_url}/rest/v1/subscription_audit_logs?{query}"
        try:
            _, _, rows = self._request_json(
                "GET", url, headers=self._auth_headers(access_token)
            )
            return rows if isinstance(rows, list) else []
        except SupabaseError as exc:
            if self._is_missing_phase6a_table_error(exc):
                return []
            raise

    def list_payment_transactions(
        self, access_token: str, limit: int = 25
    ) -> List[Dict[str, Any]]:
        """
        Read-only RLS-scoped customer payment history (`payment_transactions`).
        Falls back gracefully across Phase 6D -> 6C -> 6B columns (`42703`) or pre-6B table (`42P01`/`PGRST205`).
        """
        phase6d_select = (
            "id,owner_id,plan_code,billing_provider,is_test_mode,transaction_kind,"
            "provider_plan_id,provider_subscription_id,provider_invoice_id,provider_payment_id,"
            "billing_period_start,billing_period_end,invoice_short_url,"
            "amount_minor,refunded_amount_minor,refund_status,dispute_status,last_refund_at,last_dispute_at,"
            "currency_code,status,signature_verified,provider_status_verified,"
            "failure_code,failure_reason,created_at,updated_at"
        )
        phase6c_select = (
            "id,owner_id,plan_code,billing_provider,is_test_mode,transaction_kind,"
            "provider_plan_id,provider_subscription_id,provider_invoice_id,provider_payment_id,"
            "billing_period_start,billing_period_end,invoice_short_url,"
            "amount_minor,currency_code,status,signature_verified,provider_status_verified,"
            "failure_code,failure_reason,created_at,updated_at"
        )
        legacy_select = (
            "id,owner_id,plan_code,billing_provider,is_test_mode,"
            "provider_plan_id,provider_subscription_id,provider_invoice_id,provider_payment_id,"
            "amount_minor,currency_code,status,signature_verified,provider_status_verified,"
            "failure_code,failure_reason,created_at,updated_at"
        )
        lim = str(max(1, min(100, int(limit))))
        for select_cols in (phase6d_select, phase6c_select, legacy_select):
            query = urllib.parse.urlencode(
                {
                    "select": select_cols,
                    "order": "created_at.desc",
                    "limit": lim,
                }
            )
            url = f"{self.config.supabase_url}/rest/v1/payment_transactions?{query}"
            try:
                _, _, rows = self._request_json(
                    "GET", url, headers=self._auth_headers(access_token)
                )
                return rows if isinstance(rows, list) else []
            except SupabaseError as exc:
                if select_cols != legacy_select and self._is_missing_column_error(exc):
                    continue
                if self._is_missing_phase6a_table_error(exc):
                    return []
                raise
        return []

    def list_payment_refunds(
        self, access_token: str, limit: int = 30
    ) -> List[Dict[str, Any]]:
        """
        Read-only RLS-scoped customer refund history (`payment_refunds`).
        Requests strictly the column-scoped columns granted to `authenticated` (excludes `metadata`).
        Falls back to `[]` ONLY if Phase 6D migration `0008` is not yet deployed (`42P01`/`PGRST205`).
        """
        query = urllib.parse.urlencode(
            {
                "select": (
                    "id,owner_id,payment_transaction_id,provider,is_test_mode,"
                    "provider_refund_id,provider_payment_id,amount_minor,currency_code,"
                    "status,speed_requested,speed_processed,acquirer_arn,"
                    "failure_reason,provider_created_at,created_at,updated_at"
                ),
                "order": "created_at.desc",
                "limit": str(max(1, min(100, int(limit)))),
            }
        )
        url = f"{self.config.supabase_url}/rest/v1/payment_refunds?{query}"
        try:
            _, _, rows = self._request_json(
                "GET", url, headers=self._auth_headers(access_token)
            )
            return rows if isinstance(rows, list) else []
        except SupabaseError as exc:
            if self._is_missing_phase6a_table_error(exc):
                return []
            raise

    def list_payment_disputes(
        self, access_token: str, limit: int = 30
    ) -> List[Dict[str, Any]]:
        """
        Read-only RLS-scoped customer dispute history (`payment_disputes`).
        Requests strictly the column-scoped columns granted to `authenticated` (excludes `metadata`).
        Falls back to `[]` ONLY if Phase 6D migration `0008` is not yet deployed (`42P01`/`PGRST205`).
        """
        query = urllib.parse.urlencode(
            {
                "select": (
                    "id,owner_id,payment_transaction_id,provider,is_test_mode,"
                    "provider_dispute_id,provider_payment_id,amount_minor,amount_deducted_minor,"
                    "currency_code,reason_code,phase,status,respond_by,"
                    "provider_created_at,resolved_at,created_at,updated_at"
                ),
                "order": "created_at.desc",
                "limit": str(max(1, min(100, int(limit)))),
            }
        )
        url = f"{self.config.supabase_url}/rest/v1/payment_disputes?{query}"
        try:
            _, _, rows = self._request_json(
                "GET", url, headers=self._auth_headers(access_token)
            )
            return rows if isinstance(rows, list) else []
        except SupabaseError as exc:
            if self._is_missing_phase6a_table_error(exc):
                return []
            raise

    def list_billing_notifications(
        self, access_token: str, limit: int = 20
    ) -> List[Dict[str, Any]]:
        """
        Read-only RLS-scoped customer in-app billing notifications (`billing_notifications`).
        Falls back to `[]` ONLY if Phase 6C table is not yet deployed (`42P01`/`PGRST205`).
        """
        query = urllib.parse.urlencode(
            {
                "select": "id,owner_id,event_key,category,severity,title,message,action_url,read_at,created_at",
                "order": "created_at.desc",
                "limit": str(max(1, min(50, int(limit)))),
            }
        )
        url = f"{self.config.supabase_url}/rest/v1/billing_notifications?{query}"
        try:
            _, _, rows = self._request_json(
                "GET", url, headers=self._auth_headers(access_token)
            )
            return rows if isinstance(rows, list) else []
        except SupabaseError as exc:
            if self._is_missing_phase6a_table_error(exc):
                return []
            raise

    def mark_billing_notification_read(
        self, access_token: str, notification_id: str, read_at_iso: str
    ) -> Optional[Dict[str, Any]]:
        """Marks customer's own notification read_at via column-scoped RLS UPDATE."""
        query = urllib.parse.urlencode(
            {
                "id": f"eq.{notification_id}",
                "select": "id,read_at",
            }
        )
        url = f"{self.config.supabase_url}/rest/v1/billing_notifications?{query}"
        _, _, rows = self._request_json(
            "PATCH",
            url,
            payload={"read_at": read_at_iso},
            headers=self._auth_headers(
                access_token, {"Prefer": "return=representation"}
            ),
        )
        if isinstance(rows, list) and rows:
            return rows[0]
        return None

    def update_profile_display_name(
        self, access_token: str, user_id: str, display_name: str
    ) -> Optional[Dict[str, Any]]:
        clean = display_name.strip()[:120]
        query = urllib.parse.urlencode(
            {
                "id": f"eq.{user_id}",
                "select": "id,email,display_name,retention_days,incident_retention_days,max_incidents_per_device,updated_at",
            }
        )
        url = f"{self.config.supabase_url}/rest/v1/profiles?{query}"
        _, _, rows = self._request_json(
            "PATCH",
            url,
            payload={"display_name": clean},
            headers=self._auth_headers(
                access_token, {"Prefer": "return=representation"}
            ),
        )
        if isinstance(rows, list) and rows:
            return rows[0]
        return None

    def list_devices(self, access_token: str) -> List[Dict[str, Any]]:
        query = urllib.parse.urlencode(
            {
                "select": "id,agent_device_id,label,hostname_hash,os_family,os_release,architecture,cpu_count,status,last_seen_at,revoked_at,created_at,updated_at",
                "order": "created_at.desc",
            }
        )
        url = f"{self.config.supabase_url}/rest/v1/devices?{query}"
        _, _, rows = self._request_json(
            "GET", url, headers=self._auth_headers(access_token)
        )
        return rows if isinstance(rows, list) else []

    def get_device(
        self, access_token: str, device_id: str
    ) -> Optional[Dict[str, Any]]:
        query = urllib.parse.urlencode(
            {
                "id": f"eq.{device_id}",
                "select": "id,agent_device_id,label,hostname_hash,os_family,os_release,architecture,cpu_count,status,last_seen_at,revoked_at,created_at,updated_at",
            }
        )
        url = f"{self.config.supabase_url}/rest/v1/devices?{query}"
        _, _, rows = self._request_json(
            "GET", url, headers=self._auth_headers(access_token)
        )
        if isinstance(rows, list) and rows:
            return rows[0]
        return None

    def rename_device(
        self, access_token: str, device_id: str, new_label: str
    ) -> Optional[Dict[str, Any]]:
        """
        Securely renames an owned ACTIVE device via RLS-scoped PostgREST PATCH.
        Only sends `label` (never `status` or `revoked_at`, which are blocked by DB grants & triggers).
        """
        clean = new_label.strip()[:120]
        if not clean:
            raise SupabaseError(
                "Device name cannot be empty.",
                status_code=400,
                error_code="INVALID_DEVICE_LABEL",
            )
        query = urllib.parse.urlencode(
            {
                "id": f"eq.{device_id}",
                "status": "eq.ACTIVE",
                "select": "id,agent_device_id,label,status,last_seen_at,updated_at",
            }
        )
        url = f"{self.config.supabase_url}/rest/v1/devices?{query}"
        _, _, rows = self._request_json(
            "PATCH",
            url,
            payload={"label": clean},
            headers=self._auth_headers(
                access_token, {"Prefer": "return=representation"}
            ),
        )
        if isinstance(rows, list) and rows:
            return rows[0]
        return None

    def list_device_credentials(
        self, access_token: str, device_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Lists safe non-secret credential metadata (key_prefix, status, last_used_at).
        Never requests secret_hash (which is also excluded from authenticated DB column grants).
        """
        params: Dict[str, Any] = {
            "select": "id,device_id,key_prefix,status,last_used_at,revoked_at,revoked_reason,created_at",
            "order": "created_at.desc",
        }
        if device_id:
            params["device_id"] = f"eq.{device_id}"
        url = f"{self.config.supabase_url}/rest/v1/device_credentials?{urllib.parse.urlencode(params)}"
        _, _, rows = self._request_json(
            "GET", url, headers=self._auth_headers(access_token)
        )
        return rows if isinstance(rows, list) else []

    @staticmethod
    def _sanitize_postgrest_search(raw: Optional[str]) -> str:
        """
        Strips PostgREST logic/filter metacharacters so user search input can never
        inject filter operators inside `or=(...)` clauses.
        """
        if not raw:
            return ""
        cleaned = "".join(
            ch for ch in str(raw).strip() if ch not in "(),*%\"'\\;\r\n\t"
        )
        return cleaned.strip()[:100]

    def list_incidents_paginated(
        self,
        access_token: str,
        device_id: Optional[str] = None,
        severity: Optional[str] = None,
        verification: Optional[str] = None,
        classification: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 25,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        params: List[Tuple[str, Any]] = [
            (
                "select",
                "id,device_id,local_incident_id,occurred_at,title,severity,category,summary,verification_status,classification,incident_type,received_at",
            ),
            ("order", "occurred_at.desc"),
            ("limit", max(1, min(100, int(limit)))),
            ("offset", max(0, int(offset))),
        ]
        if device_id:
            params.append(("device_id", f"eq.{device_id}"))
        if severity and severity.upper() in ("INFO", "WARN", "CRITICAL"):
            params.append(("severity", f"eq.{severity.upper()}"))
        if verification and verification.upper() in ("CONFIRMED", "OBSERVED", "SUSPECTED"):
            params.append(("verification_status", f"eq.{verification.upper()}"))
        if classification:
            clean_cls = "".join(
                ch for ch in str(classification).strip().upper()
                if ch.isalnum() or ch == "_"
            )[:64]
            if clean_cls and clean_cls != "ALL":
                params.append(("classification", f"eq.{clean_cls}"))
        if date_from:
            params.append(("occurred_at", f"gte.{date_from}"))
        if date_to:
            params.append(("occurred_at", f"lte.{date_to}"))
        clean_q = self._sanitize_postgrest_search(search)
        if clean_q:
            pattern = f"*{clean_q}*"
            params.append(
                (
                    "or",
                    f"(title.ilike.{pattern},summary.ilike.{pattern},local_incident_id.ilike.{pattern},category.ilike.{pattern},incident_type.ilike.{pattern})",
                )
            )
        url = f"{self.config.supabase_url}/rest/v1/incidents?{urllib.parse.urlencode(params)}"
        _, resp_headers, rows = self._request_json(
            "GET",
            url,
            headers=self._auth_headers(access_token, {"Prefer": "count=exact"}),
        )
        items = rows if isinstance(rows, list) else []
        total = self._parse_content_range_total(resp_headers, len(items))
        return items, total

    def delete_incident(self, access_token: str, incident_id: str) -> bool:
        """Deletes an owned incident via RLS-scoped PostgREST DELETE (cascades events & snapshot)."""
        query = urllib.parse.urlencode({"id": f"eq.{incident_id}", "select": "id"})
        url = f"{self.config.supabase_url}/rest/v1/incidents?{query}"
        _, _, rows = self._request_json(
            "DELETE",
            url,
            headers=self._auth_headers(
                access_token, {"Prefer": "return=representation"}
            ),
        )
        return isinstance(rows, list) and len(rows) > 0

    def list_incidents(
        self,
        access_token: str,
        device_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        items, _ = self.list_incidents_paginated(
            access_token=access_token, device_id=device_id, limit=limit, offset=0
        )
        return items

    def get_incident_detail(
        self, access_token: str, incident_id: str
    ) -> Optional[Dict[str, Any]]:
        inc_q = urllib.parse.urlencode(
            {
                "id": f"eq.{incident_id}",
                "select": "id,device_id,local_incident_id,occurred_at,title,severity,category,summary,verification_status,classification,incident_type,received_at",
            }
        )
        try:
            _, _, inc_rows = self._request_json(
                "GET",
                f"{self.config.supabase_url}/rest/v1/incidents?{inc_q}",
                headers=self._auth_headers(access_token),
            )
        except SupabaseError as exc:
            if exc.status_code == 400 and (
                exc.error_code == "22P02" or "invalid input syntax for type uuid" in exc.message.lower()
            ):
                return None
            raise
        if not isinstance(inc_rows, list) or not inc_rows:
            return None
        incident = inc_rows[0]

        ev_q = urllib.parse.urlencode(
            {
                "incident_id": f"eq.{incident_id}",
                "select": "event_order,offset_seconds,event_time,category,severity,message",
                "order": "event_order.asc",
            }
        )
        _, _, ev_rows = self._request_json(
            "GET",
            f"{self.config.supabase_url}/rest/v1/incident_events?{ev_q}",
            headers=self._auth_headers(access_token),
        )

        snap_q = urllib.parse.urlencode(
            {
                "incident_id": f"eq.{incident_id}",
                "select": "window_seconds,sample_count,cpu_peak,memory_peak,disk_peak,duration_seconds,telemetry_series,relationship_map,detection_context",
            }
        )
        _, _, snap_rows = self._request_json(
            "GET",
            f"{self.config.supabase_url}/rest/v1/incident_snapshots?{snap_q}",
            headers=self._auth_headers(access_token),
        )

        snapshot = snap_rows[0] if isinstance(snap_rows, list) and snap_rows else {}
        return {
            "incident": incident,
            "events": ev_rows if isinstance(ev_rows, list) else [],
            "snapshot": snapshot,
        }

    def list_telemetry_batches_paginated(
        self,
        access_token: str,
        device_id: Optional[str] = None,
        since_iso: Optional[str] = None,
        limit: int = 60,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        params: Dict[str, Any] = {
            "select": "id,device_id,window_start,window_end,sample_count,cpu_avg,cpu_max,memory_avg,memory_max,disk_avg,disk_max,net_sent_bytes,net_recv_bytes,received_at",
            "order": "window_end.desc",
            "limit": max(1, min(1000, int(limit))),
            "offset": max(0, int(offset)),
        }
        if device_id:
            params["device_id"] = f"eq.{device_id}"
        if since_iso:
            params["window_end"] = f"gte.{since_iso}"
        url = f"{self.config.supabase_url}/rest/v1/telemetry_batches?{urllib.parse.urlencode(params)}"
        _, resp_headers, rows = self._request_json(
            "GET",
            url,
            headers=self._auth_headers(access_token, {"Prefer": "count=exact"}),
        )
        items = rows if isinstance(rows, list) else []
        total = self._parse_content_range_total(resp_headers, len(items))
        return items, total

    def list_telemetry_batches(
        self,
        access_token: str,
        device_id: Optional[str] = None,
        limit: int = 60,
        since_iso: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        items, _ = self.list_telemetry_batches_paginated(
            access_token=access_token,
            device_id=device_id,
            since_iso=since_iso,
            limit=limit,
            offset=0,
        )
        return items

    def count_table_rows(self, access_token: str, table: str) -> int:
        """
        Lightweight free-tier row counter using PostgREST `Prefer: count=exact`
        with `limit=1` so minimal payload bytes cross the network.
        """
        allowed_tables = {
            "devices",
            "telemetry_batches",
            "incidents",
            "incident_snapshots",
            "incident_events",
            "device_credentials",
        }
        if table not in allowed_tables:
            raise ValueError(f"Unsupported count table: {table}")
        url = f"{self.config.supabase_url}/rest/v1/{table}?select=id&limit=1"
        _, resp_headers, rows = self._request_json(
            "GET",
            url,
            headers=self._auth_headers(access_token, {"Prefer": "count=exact"}),
        )
        fallback = len(rows) if isinstance(rows, list) else 0
        return self._parse_content_range_total(resp_headers, fallback)

    # ------------------------------------------------------------------
    # Edge Functions: Device Management, Pairing, & Ingestion
    # ------------------------------------------------------------------

    def create_pairing_code(
        self,
        access_token: str,
        label: str = "Workstation",
        ttl_minutes: int = 10,
        target_device_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "action": "create_pairing_code",
            "label": label,
            "ttl_minutes": ttl_minutes,
        }
        if target_device_id:
            payload["target_device_id"] = target_device_id
        _, _, data = self._request_json(
            "POST",
            self.config.device_manage_endpoint,
            payload=payload,
            headers=self._auth_headers(access_token),
        )
        return data if isinstance(data, dict) else {}

    def revoke_device(
        self,
        access_token: str,
        device_id: str,
        reason: str = "Revoked by account owner",
    ) -> Dict[str, Any]:
        _, _, data = self._request_json(
            "POST",
            self.config.device_manage_endpoint,
            payload={
                "action": "revoke_device",
                "device_id": device_id,
                "reason": reason,
            },
            headers=self._auth_headers(access_token),
        )
        return data if isinstance(data, dict) else {}

    def rotate_device_credentials(
        self,
        access_token: str,
        device_id: str,
        mode: str = "pairing_code",
    ) -> Dict[str, Any]:
        _, _, data = self._request_json(
            "POST",
            self.config.device_manage_endpoint,
            payload={
                "action": "rotate_credentials",
                "device_id": device_id,
                "mode": mode,
            },
            headers=self._auth_headers(access_token),
        )
        return data if isinstance(data, dict) else {}

    def enforce_retention(
        self,
        access_token: str,
        retention_days: int = 14,
        incident_retention_days: int = 90,
    ) -> Dict[str, Any]:
        _, _, data = self._request_json(
            "POST",
            self.config.device_manage_endpoint,
            payload={
                "action": "enforce_retention",
                "retention_days": retention_days,
                "incident_retention_days": incident_retention_days,
            },
            headers=self._auth_headers(access_token),
        )
        return data if isinstance(data, dict) else {}

    def create_razorpay_subscription(
        self,
        access_token: str,
        plan_code: str,
    ) -> Dict[str, Any]:
        _, _, data = self._request_json(
            "POST",
            self.config.billing_checkout_endpoint,
            payload={
                "action": "create_subscription",
                "plan_code": str(plan_code or "").strip().upper(),
            },
            headers=self._auth_headers(access_token),
        )
        return data if isinstance(data, dict) else {}

    def verify_razorpay_payment(
        self,
        access_token: str,
        *,
        razorpay_payment_id: str,
        razorpay_subscription_id: str,
        razorpay_signature: str,
    ) -> Dict[str, Any]:
        _, _, data = self._request_json(
            "POST",
            self.config.billing_checkout_endpoint,
            payload={
                "action": "verify_payment",
                "razorpay_payment_id": str(razorpay_payment_id or "").strip(),
                "razorpay_subscription_id": str(razorpay_subscription_id or "").strip(),
                "razorpay_signature": str(razorpay_signature or "").strip(),
            },
            headers=self._auth_headers(access_token),
        )
        return data if isinstance(data, dict) else {}

    def record_razorpay_payment_failure(
        self,
        access_token: str,
        *,
        razorpay_subscription_id: str,
        razorpay_payment_id: str = "",
        error_code: str = "",
        error_description: str = "",
    ) -> Dict[str, Any]:
        _, _, data = self._request_json(
            "POST",
            self.config.billing_checkout_endpoint,
            payload={
                "action": "record_failure",
                "razorpay_subscription_id": str(razorpay_subscription_id or "").strip(),
                "razorpay_payment_id": str(razorpay_payment_id or "").strip(),
                "error_code": str(error_code or "CHECKOUT_PAYMENT_FAILED").strip()[:80],
                "error_description": str(error_description or "").strip()[:300],
            },
            headers=self._auth_headers(access_token),
        )
        return data if isinstance(data, dict) else {}

    def cancel_razorpay_subscription(
        self,
        access_token: str,
        *,
        confirm_cancel: bool = True,
        reason: str = "",
    ) -> Dict[str, Any]:
        _, _, data = self._request_json(
            "POST",
            self.config.billing_lifecycle_endpoint,
            payload={
                "action": "cancel_subscription",
                "confirm_cancel": bool(confirm_cancel),
                "reason": str(reason or "").strip()[:200],
            },
            headers=self._auth_headers(access_token),
        )
        return data if isinstance(data, dict) else {}

    def reconcile_razorpay_subscription(
        self,
        access_token: str,
    ) -> Dict[str, Any]:
        _, _, data = self._request_json(
            "POST",
            self.config.billing_lifecycle_endpoint,
            payload={"action": "reconcile_subscription"},
            headers=self._auth_headers(access_token),
        )
        return data if isinstance(data, dict) else {}

    def get_razorpay_upgrade_quote(
        self,
        access_token: str,
    ) -> Dict[str, Any]:
        _, _, data = self._request_json(
            "POST",
            self.config.billing_lifecycle_endpoint,
            payload={"action": "upgrade_quote"},
            headers=self._auth_headers(access_token),
        )
        return data if isinstance(data, dict) else {}

    def pair_device(
        self,
        pairing_code: str,
        identity: Dict[str, Any],
        label: Optional[str] = None,
        pair_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        target_url = pair_url or self.config.pair_endpoint
        if not target_url:
            raise SupabaseError(
                "Pairing endpoint URL is not configured.",
                status_code=400,
                error_code="PAIR_URL_MISSING",
            )
        payload: Dict[str, Any] = {
            "pairing_code": pairing_code,
            "agent_device_id": identity["device_id"],
            "hostname_hash": identity.get("hostname_hash", ""),
            "os_family": identity.get("os_family", "unknown"),
            "os_release": identity.get("os_release", "unknown"),
            "architecture": identity.get("architecture", "unknown"),
            "cpu_count": int(identity.get("cpu_count", 1)),
        }
        if label:
            payload["label"] = label
        _, _, data = self._request_json(
            "POST",
            target_url,
            payload=payload,
            require_config=pair_url is None,
        )
        return data if isinstance(data, dict) else {}

    def ingest_batch(
        self,
        ingest_url: str,
        device_secret: str,
        items: List[Dict[str, Any]],
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        """
        Submits a batch of sanitized items to the ingest-telemetry Edge Function.
        Authenticates with X-BlackBox-Device-Key; never sends service-role keys.
        """
        headers = {
            "X-BlackBox-Device-Key": device_secret,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.config.supabase_publishable_key:
            headers["apikey"] = self.config.supabase_publishable_key
        status, resp_headers, raw = self.transport(
            "POST",
            ingest_url,
            headers,
            json.dumps({"items": items}).encode("utf-8"),
            self.config.request_timeout_seconds,
        )
        parsed: Dict[str, Any] = {}
        if raw:
            try:
                val = json.loads(raw.decode("utf-8"))
                if isinstance(val, dict):
                    parsed = val
            except (UnicodeDecodeError, ValueError):
                parsed = {"error": raw.decode("utf-8", errors="replace")}
        return status, resp_headers, parsed
