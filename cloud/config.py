from dataclasses import dataclass, field
import os
from typing import Dict, Optional


def load_dotenv_file(dotenv_path: Optional[str] = None) -> Dict[str, str]:
    """
    Loads local .env variables using python-dotenv when installed (falling back to a
    built-in parser if unavailable). Never overwrites variables already set in os.environ.
    """
    if dotenv_path is None:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        dotenv_path = os.path.join(root, ".env")

    loaded: Dict[str, str] = {}
    if not os.path.isfile(dotenv_path):
        return loaded

    try:
        from dotenv import dotenv_values  # type: ignore

        for key, value in dotenv_values(dotenv_path).items():
            if key and value is not None and key not in os.environ:
                os.environ[key] = str(value)
                loaded[key] = str(value)
        return loaded
    except ImportError:
        pass

    try:
        with open(dotenv_path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                    value = value[1:-1]
                if key and key not in os.environ:
                    os.environ[key] = value
                    loaded[key] = value
    except OSError:
        return loaded
    return loaded


def _is_truthy(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes", "on")


@dataclass
class CloudConfig:
    """
    Phase 2-5 cloud & runtime configuration.
    Strictly uses SUPABASE_URL + SUPABASE_PUBLISHABLE_KEY only.
    Never loads or exposes service-role keys to Flask or the monitoring agent.
    """

    supabase_url: str = ""
    supabase_publishable_key: str = ""
    app_base_url: str = "http://127.0.0.1:5000"
    cloud_sync_enabled: bool = False
    ingest_url_override: str = ""
    retention_days: int = 14
    request_timeout_seconds: float = 15.0
    app_mode: str = "local"
    force_https: Optional[bool] = None
    trust_proxy_count: Optional[int] = None
    rate_limit_enabled: bool = True
    public_signup_enabled: Optional[bool] = None
    billing_enforcement_mode: str = "beta_grandfather"
    billing_environment: str = ""
    razorpay_test_mode_enabled: bool = False
    razorpay_live_mode_enabled: bool = False
    billing_emergency_kill_switch: bool = False
    _test_mode_requested_in_production: bool = field(default=False, init=False, repr=False)
    _live_mode_requested_outside_production: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        self.supabase_url = (self.supabase_url or "").strip().rstrip("/")
        self.supabase_publishable_key = (self.supabase_publishable_key or "").strip()
        self.app_base_url = (self.app_base_url or "http://127.0.0.1:5000").strip().rstrip("/")
        self.ingest_url_override = (self.ingest_url_override or "").strip().rstrip("/")
        self.retention_days = max(1, min(90, int(self.retention_days or 14)))
        self.request_timeout_seconds = max(2.0, float(self.request_timeout_seconds or 15.0))
        normalized_mode = (self.app_mode or "local").strip().lower()
        if normalized_mode in ("cloud_public", "public", "production", "cloud"):
            self.app_mode = "cloud_public"
        else:
            self.app_mode = "local"
        if self.force_https is None:
            self.force_https = self.is_public_cloud and self.app_base_url.startswith("https://")
        else:
            self.force_https = bool(self.force_https)
        if self.trust_proxy_count is None:
            self.trust_proxy_count = 1 if self.is_public_cloud else 0
        else:
            self.trust_proxy_count = max(0, min(5, int(self.trust_proxy_count)))
        self.rate_limit_enabled = bool(self.rate_limit_enabled)
        if self.public_signup_enabled is None:
            # Closed Beta default: public registration disabled in cloud_public mode
            self.public_signup_enabled = not self.is_public_cloud
        else:
            self.public_signup_enabled = bool(self.public_signup_enabled)
        b_mode = (self.billing_enforcement_mode or "beta_grandfather").strip().lower()
        self.billing_enforcement_mode = "enforce" if b_mode == "enforce" else "beta_grandfather"
        b_env = (self.billing_environment or "").strip().lower()
        if not b_env:
            # Fail closed: cloud_public defaults to "production" unless explicitly set to "staging"
            b_env = "production" if self.is_public_cloud else "development"
        if b_env not in ("production", "staging", "development"):
            b_env = "production"
        self.billing_environment = b_env
        self.billing_emergency_kill_switch = bool(self.billing_emergency_kill_switch)
        # Phase 6D strict dual-mode isolation (fail-closed on cross-environment misconfiguration):
        # - production: test mode is PERMANENTLY blocked; live mode requires explicit opt-in.
        # - staging/development: live mode is PERMANENTLY blocked; test mode requires explicit opt-in.
        if self.billing_environment == "production":
            self._test_mode_requested_in_production = bool(self.razorpay_test_mode_enabled)
            self._live_mode_requested_outside_production = False
            self.razorpay_test_mode_enabled = False
            if self._test_mode_requested_in_production:
                # Fail closed: never allow live payments if test-mode flag was accidentally set in prod
                self.razorpay_live_mode_enabled = False
            else:
                self.razorpay_live_mode_enabled = bool(self.razorpay_live_mode_enabled)
        else:
            self._test_mode_requested_in_production = False
            self._live_mode_requested_outside_production = bool(self.razorpay_live_mode_enabled)
            self.razorpay_live_mode_enabled = False
            if self._live_mode_requested_outside_production:
                # Fail closed: never allow test payments if live-mode flag was accidentally set in staging/dev
                self.razorpay_test_mode_enabled = False
            else:
                self.razorpay_test_mode_enabled = bool(self.razorpay_test_mode_enabled)

    @property
    def payment_mode(self) -> str:
        """Returns active Razorpay mode: 'live' (prod only), 'test' (staging/dev only), or 'disabled'."""
        if self.billing_environment == "production" and self.razorpay_live_mode_enabled:
            return "live"
        if self.billing_environment != "production" and self.razorpay_test_mode_enabled:
            return "test"
        return "disabled"

    @property
    def payments_active(self) -> bool:
        """True when either live mode (in production) or test mode (in staging/dev) is active."""
        return self.payment_mode in ("live", "test")

    @property
    def new_checkouts_allowed(self) -> bool:
        """True when payments are active AND the emergency checkout kill switch is OFF."""
        return self.payments_active and not self.billing_emergency_kill_switch

    @property
    def is_public_cloud(self) -> bool:
        return self.app_mode == "cloud_public"

    @property
    def is_configured(self) -> bool:
        return bool(
            self.supabase_url
            and self.supabase_publishable_key
            and self.supabase_url.startswith(("https://", "http://"))
            and "supabase.com/dashboard/" not in self.supabase_url
            and "YOUR_PROJECT_REF" not in self.supabase_url
            and "YOUR_SUPABASE_" not in self.supabase_publishable_key
        )

    @property
    def ingest_endpoint(self) -> str:
        if self.ingest_url_override:
            return self.ingest_url_override
        if not self.supabase_url:
            return ""
        return f"{self.supabase_url}/functions/v1/ingest-telemetry"

    @property
    def pair_endpoint(self) -> str:
        if not self.supabase_url:
            return ""
        return f"{self.supabase_url}/functions/v1/pair-device"

    @property
    def device_manage_endpoint(self) -> str:
        if not self.supabase_url:
            return ""
        return f"{self.supabase_url}/functions/v1/device-manage"

    @property
    def billing_checkout_endpoint(self) -> str:
        if not self.supabase_url:
            return ""
        return f"{self.supabase_url}/functions/v1/billing-checkout"

    @property
    def billing_lifecycle_endpoint(self) -> str:
        if not self.supabase_url:
            return ""
        return f"{self.supabase_url}/functions/v1/billing-lifecycle"

    @classmethod
    def from_env(
        cls,
        load_dotenv: bool = True,
        app_mode_override: Optional[str] = None,
    ) -> "CloudConfig":
        if load_dotenv:
            load_dotenv_file()
        env = os.environ
        try:
            retention = int(env.get("BLACKBOX_CLOUD_RETENTION_DAYS", "14") or "14")
        except ValueError:
            retention = 14
        mode_raw = app_mode_override if app_mode_override is not None else env.get("APP_MODE", "local")
        force_https_raw = env.get("FORCE_HTTPS")
        force_https_val: Optional[bool] = (
            _is_truthy(force_https_raw) if (force_https_raw is not None and force_https_raw.strip() != "") else None
        )
        trust_proxy_raw = env.get("TRUST_PROXY_COUNT")
        trust_proxy_val: Optional[int] = None
        if trust_proxy_raw is not None and trust_proxy_raw.strip() != "":
            try:
                trust_proxy_val = int(trust_proxy_raw.strip())
            except ValueError:
                trust_proxy_val = 0
        rate_limit_raw = env.get("APP_RATE_LIMIT_ENABLED", "1")
        public_signup_raw = env.get("PUBLIC_SIGNUP_ENABLED")
        public_signup_val: Optional[bool] = (
            _is_truthy(public_signup_raw)
            if (public_signup_raw is not None and public_signup_raw.strip() != "")
            else None
        )
        return cls(
            supabase_url=env.get("SUPABASE_URL", ""),
            supabase_publishable_key=env.get("SUPABASE_PUBLISHABLE_KEY", ""),
            app_base_url=env.get("APP_BASE_URL", "http://127.0.0.1:5000"),
            cloud_sync_enabled=_is_truthy(env.get("BLACKBOX_CLOUD_SYNC_ENABLED", "0")),
            ingest_url_override=env.get("BLACKBOX_CLOUD_INGEST_URL", ""),
            retention_days=retention,
            app_mode=mode_raw or "local",
            force_https=force_https_val,
            trust_proxy_count=trust_proxy_val,
            rate_limit_enabled=_is_truthy(rate_limit_raw),
            public_signup_enabled=public_signup_val,
            billing_enforcement_mode=env.get("BILLING_ENFORCEMENT_MODE", "beta_grandfather"),
            billing_environment=env.get("BILLING_ENVIRONMENT", ""),
            razorpay_test_mode_enabled=_is_truthy(env.get("RAZORPAY_TEST_MODE_ENABLED", "0")),
            razorpay_live_mode_enabled=_is_truthy(env.get("RAZORPAY_LIVE_MODE_ENABLED", "0")),
            billing_emergency_kill_switch=_is_truthy(env.get("BILLING_EMERGENCY_KILL_SWITCH", "0")),
        )
