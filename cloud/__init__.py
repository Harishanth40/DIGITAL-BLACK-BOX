"""
Digital Black Box Cloud Package.

Uses PEP 562 lazy attribute loading so the standalone monitoring agent bundle
(which intentionally ships only `cloud.config` and `cloud.supabase_client`,
excluding Flask, dashboard, reconstruction, and report modules) never fails on
import, while existing server-side imports from `cloud` continue to work
seamlessly.
"""

import importlib
from typing import Any, Dict, List, Tuple

_LAZY_EXPORTS: Dict[str, Tuple[str, str]] = {
    # Standalone-agent-safe client exports
    "CloudConfig": ("cloud.config", "CloudConfig"),
    "load_dotenv_file": ("cloud.config", "load_dotenv_file"),
    "SupabaseClient": ("cloud.supabase_client", "SupabaseClient"),
    "SupabaseError": ("cloud.supabase_client", "SupabaseError"),
    # Server-side dashboard, reconstruction, and forensic report exports
    "build_fleet_overview": ("cloud.dashboard", "build_fleet_overview"),
    "classify_device_status": ("cloud.dashboard", "classify_device_status"),
    "classify_telemetry_freshness": ("cloud.dashboard", "classify_telemetry_freshness"),
    "downsample_telemetry_for_charts": ("cloud.dashboard", "downsample_telemetry_for_charts"),
    "estimate_storage_overview": ("cloud.dashboard", "estimate_storage_overview"),
    "resolve_time_range": ("cloud.dashboard", "resolve_time_range"),
    "analyze_recording_coverage": ("cloud.reconstruction", "analyze_recording_coverage"),
    "build_cloud_incident_reconstruction": (
        "cloud.reconstruction",
        "build_cloud_incident_reconstruction",
    ),
    "build_deterministic_analysis": ("cloud.reconstruction", "build_deterministic_analysis"),
    "is_simulated_incident_record": ("cloud.reconstruction", "is_simulated_incident_record"),
    "build_forensic_json_report": ("cloud.reports", "build_forensic_json_report"),
    "build_forensic_pdf_report": ("cloud.reports", "build_forensic_pdf_report"),
    "make_report_filename": ("cloud.reports", "make_report_filename"),
    # Phase 6A subscription & entitlement exports
    "build_plan_change_preview": ("cloud.subscriptions", "build_plan_change_preview"),
    "estimate_plan_storage_and_capacity": (
        "cloud.subscriptions",
        "estimate_plan_storage_and_capacity",
    ),
    "load_plan_catalog": ("cloud.subscriptions", "load_plan_catalog"),
    "ordered_plans": ("cloud.subscriptions", "ordered_plans"),
    "resolve_user_entitlements": ("cloud.subscriptions", "resolve_user_entitlements"),
    # Phase 6B Razorpay test-mode payment helper exports
    "compute_razorpay_subscription_signature": (
        "cloud.payments",
        "compute_razorpay_subscription_signature",
    ),
    "compute_razorpay_webhook_signature": (
        "cloud.payments",
        "compute_razorpay_webhook_signature",
    ),
    "format_payment_transaction_for_ui": (
        "cloud.payments",
        "format_payment_transaction_for_ui",
    ),
    "format_billing_notification_for_ui": (
        "cloud.payments",
        "format_billing_notification_for_ui",
    ),
    "build_upgrade_quote": ("cloud.payments", "build_upgrade_quote"),
    "sanitize_razorpay_hosted_url": ("cloud.payments", "sanitize_razorpay_hosted_url"),
    "validate_paid_plan_code": ("cloud.payments", "validate_paid_plan_code"),
    "validate_razorpay_test_key_id": ("cloud.payments", "validate_razorpay_test_key_id"),
    "verify_razorpay_subscription_signature": (
        "cloud.payments",
        "verify_razorpay_subscription_signature",
    ),
    "verify_razorpay_webhook_signature": (
        "cloud.payments",
        "verify_razorpay_webhook_signature",
    ),
}

__all__ = sorted(_LAZY_EXPORTS.keys())


def __getattr__(name: str) -> Any:
    spec = _LAZY_EXPORTS.get(name)
    if spec is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = spec
    module = importlib.import_module(module_name)
    value = getattr(module, attr_name)
    globals()[name] = value
    return value


def __dir__() -> List[str]:
    return sorted(set(globals().keys()) | set(__all__))
