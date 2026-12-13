"""
Phase 6B — Razorpay Test-Mode Payment Validation, Cryptographic Verification,
and Safe Payment History Formatting Helpers.

Security guarantees:
- Pure Python stdlib (`hmac`, `hashlib`, `re`) — zero third-party billing SDK bloat.
- Strictly enforces Razorpay TEST MODE (`rzp_test_*`); hard-rejects `rzp_live_*`.
- Strict identifier & 64-hex SHA-256 signature validation matching Edge Functions.
- Never loads, stores, or logs Razorpay secret keys or Supabase service-role keys
  (all privileged secret operations reside exclusively inside Supabase Edge Functions).
- Never bundled into the standalone Windows monitoring agent ZIP.
"""

import hashlib
import hmac
import re
from typing import Any, Dict, Optional

PAID_PLAN_CODES = frozenset({"PRO", "BUSINESS"})

SAFE_TRANSACTION_STATUSES = frozenset(
    {"CREATED", "PENDING", "AUTHENTICATED", "CAPTURED", "FAILED", "REFUNDED", "CANCELED"}
)

SAFE_TRANSACTION_KINDS = frozenset({"INITIAL", "RENEWAL", "UPGRADE", "RETRY_RECOVERY"})

SAFE_NOTIFICATION_CATEGORIES = frozenset(
    {
        "ACTIVATED",
        "RENEWAL_SUCCEEDED",
        "RENEWAL_FAILED",
        "HALTED",
        "CANCELLATION_SCHEDULED",
        "CANCELED",
        "DOWNGRADED_TO_FREE",
        "UPGRADED",
        "RECOVERED",
    }
)

SAFE_NOTIFICATION_SEVERITIES = frozenset({"INFO", "WARNING", "ERROR"})

_RZP_TEST_KEY_ID_RE = re.compile(r"^rzp_test_[A-Za-z0-9]{8,48}$")
_RZP_PAYMENT_ID_RE = re.compile(r"^pay_[A-Za-z0-9]{6,64}$")
_RZP_SUBSCRIPTION_ID_RE = re.compile(r"^sub_[A-Za-z0-9]{6,64}$")
_RZP_INVOICE_ID_RE = re.compile(r"^inv_[A-Za-z0-9]{6,64}$")
_RZP_PLAN_ID_RE = re.compile(r"^plan_[A-Za-z0-9]{6,64}$")
_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
_RZP_HOSTED_URL_RE = re.compile(
    r"^https://(rzp\.io|api\.razorpay\.com|pages\.razorpay\.com)/[^\s\"'<>]{1,460}$"
)
_INTERNAL_CLOUD_PATH_RE = re.compile(r"^/cloud/[A-Za-z0-9/_-]{0,120}$")
_INVISIBLE_EDGE_CHARS = " \t\r\n\ufeff\u200b\u200c\u200d\u2060\u00a0"


def _normalize_secret_value(value: str) -> str:
    clean = str(value or "").strip(_INVISIBLE_EDGE_CHARS)
    if len(clean) >= 2 and (
        (clean[0] == '"' and clean[-1] == '"')
        or (clean[0] == "'" and clean[-1] == "'")
    ):
        clean = clean[1:-1].strip(_INVISIBLE_EDGE_CHARS)
    return clean


def is_valid_razorpay_payment_id(value: str) -> bool:
    return bool(_RZP_PAYMENT_ID_RE.match(str(value or "").strip()))


def is_valid_razorpay_subscription_id(value: str) -> bool:
    return bool(_RZP_SUBSCRIPTION_ID_RE.match(str(value or "").strip()))


def is_valid_razorpay_invoice_id(value: str) -> bool:
    return bool(_RZP_INVOICE_ID_RE.match(str(value or "").strip()))


def is_valid_razorpay_plan_id(value: str) -> bool:
    return bool(_RZP_PLAN_ID_RE.match(str(value or "").strip()))


def is_valid_hex_sha256(value: str) -> bool:
    return bool(_HEX_SHA256_RE.match(str(value or "").strip()))


def validate_razorpay_test_key_id(key_id: str) -> str:
    """
    Validates that a Razorpay Key ID is strictly a test-mode key (`rzp_test_<alphanumeric>`).
    Sanitizes accidental whitespace/BOM/single wrapping quotes without weakening validation.
    Case-insensitively hard-rejects live keys (`rzp_live_*`) and malformed/swapped values.
    """
    clean = _normalize_secret_value(key_id)
    if not clean:
        raise ValueError("Razorpay test-mode key_id is missing.")
    if clean.lower().startswith("rzp_live_"):
        raise ValueError("Live Razorpay keys (rzp_live_*) are forbidden in Phase 6B test mode.")
    if not _RZP_TEST_KEY_ID_RE.match(clean):
        raise ValueError(
            "Invalid Razorpay test-mode key_id (must match rzp_test_<alphanumeric>)."
        )
    return clean


def validate_paid_plan_code(plan_code: str) -> str:
    """Allows strictly paid subscription plan codes (`PRO` or `BUSINESS`)."""
    code = str(plan_code or "").strip().upper()
    if code not in PAID_PLAN_CODES:
        raise ValueError(f"Plan {plan_code!r} is not eligible for paid Razorpay checkout (expected PRO or BUSINESS).")
    return code


def compute_razorpay_subscription_signature(
    payment_id: str,
    subscription_id: str,
    key_secret: str,
) -> str:
    """
    Computes official Razorpay Subscription Checkout HMAC-SHA256 signature:
        HMAC_SHA256(razorpay_payment_id + "|" + stored_razorpay_subscription_id, key_secret)
    """
    msg = f"{payment_id.strip()}|{subscription_id.strip()}".encode("utf-8")
    return hmac.new(key_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_razorpay_subscription_signature(
    payment_id: str,
    subscription_id: str,
    provided_signature: str,
    key_secret: str,
) -> bool:
    """Constant-time verification of official Razorpay Subscription Checkout signature."""
    if not (
        is_valid_razorpay_payment_id(payment_id)
        and is_valid_razorpay_subscription_id(subscription_id)
        and is_valid_hex_sha256(provided_signature)
        and key_secret
    ):
        return False
    expected = compute_razorpay_subscription_signature(payment_id, subscription_id, key_secret)
    return hmac.compare_digest(expected, str(provided_signature).strip().lower())


def compute_razorpay_webhook_signature(raw_body: bytes, webhook_secret: str) -> str:
    """Computes Razorpay Webhook HMAC-SHA256 signature over raw request body bytes."""
    return hmac.new(webhook_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


def verify_razorpay_webhook_signature(
    raw_body: bytes,
    provided_signature: str,
    webhook_secret: str,
) -> bool:
    """Constant-time verification of X-Razorpay-Signature over raw UTF-8 body bytes."""
    if not (raw_body and is_valid_hex_sha256(provided_signature) and webhook_secret):
        return False
    expected = compute_razorpay_webhook_signature(raw_body, webhook_secret)
    return hmac.compare_digest(expected, str(provided_signature).strip().lower())


def format_inr_minor(amount_minor: int) -> str:
    """Formats minor INR paise (e.g. 29900) as a clean display string ('₹299' or '₹299.50')."""
    amt = max(0, int(amount_minor or 0))
    rupees, paise = divmod(amt, 100)
    if paise == 0:
        return f"₹{rupees}"
    return f"₹{rupees}.{paise:02d}"


def sanitize_razorpay_hosted_url(url: Any) -> Optional[str]:
    """
    Allows ONLY official Razorpay hosted invoice/payment links (`rzp.io`, `api.razorpay.com`,
    `pages.razorpay.com`). Rejects arbitrary external URLs to prevent open-redirect phishing.
    """
    clean = _normalize_secret_value(str(url or ""))
    if not clean or len(clean) > 512:
        return None
    return clean if _RZP_HOSTED_URL_RE.match(clean) else None


def sanitize_billing_action_url(url: Any) -> Optional[str]:
    """Allows either a safe internal `/cloud/...` path or a validated Razorpay hosted URL."""
    clean = _normalize_secret_value(str(url or ""))
    if not clean or len(clean) > 512:
        return None
    if _INTERNAL_CLOUD_PATH_RE.match(clean):
        return clean
    return sanitize_razorpay_hosted_url(clean)


def format_payment_transaction_for_ui(row: Dict[str, Any]) -> Dict[str, Any]:
    """
    Sanitizes and normalizes a `payment_transactions` row for safe browser display.
    Never returns secrets or raw internal payloads.
    """
    status = str(row.get("status") or "PENDING").strip().upper()
    if status not in SAFE_TRANSACTION_STATUSES:
        status = "PENDING"
    tx_kind = str(row.get("transaction_kind") or "INITIAL").strip().upper()
    if tx_kind not in SAFE_TRANSACTION_KINDS:
        tx_kind = "INITIAL"
    amount_minor = max(0, int(row.get("amount_minor") or 0))
    return {
        "id": str(row.get("id") or ""),
        "plan_code": str(row.get("plan_code") or "FREE").strip().upper(),
        "billing_provider": str(row.get("billing_provider") or "RAZORPAY").strip().upper(),
        "is_test_mode": bool(row.get("is_test_mode", True)),
        "transaction_kind": tx_kind,
        "provider_plan_id": str(row.get("provider_plan_id") or ""),
        "provider_subscription_id": str(row.get("provider_subscription_id") or ""),
        "provider_invoice_id": str(row.get("provider_invoice_id") or ""),
        "provider_payment_id": str(row.get("provider_payment_id") or ""),
        "billing_period_start": row.get("billing_period_start"),
        "billing_period_end": row.get("billing_period_end"),
        "invoice_short_url": sanitize_razorpay_hosted_url(row.get("invoice_short_url")),
        "amount_minor": amount_minor,
        "amount_display": format_inr_minor(amount_minor),
        "currency_code": str(row.get("currency_code") or "INR").strip().upper(),
        "status": status,
        "signature_verified": bool(row.get("signature_verified", False)),
        "provider_status_verified": bool(row.get("provider_status_verified", False)),
        "failure_code": str(row.get("failure_code") or "")[:80],
        "failure_reason": str(row.get("failure_reason") or "")[:300],
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }


def format_billing_notification_for_ui(row: Dict[str, Any]) -> Dict[str, Any]:
    """Sanitizes a `billing_notifications` row for safe browser display."""
    cat = str(row.get("category") or "ACTIVATED").strip().upper()
    if cat not in SAFE_NOTIFICATION_CATEGORIES:
        cat = "ACTIVATED"
    sev = str(row.get("severity") or "INFO").strip().upper()
    if sev not in SAFE_NOTIFICATION_SEVERITIES:
        sev = "INFO"
    return {
        "id": str(row.get("id") or ""),
        "category": cat,
        "severity": sev,
        "title": str(row.get("title") or "Billing Update")[:120],
        "message": str(row.get("message") or "")[:500],
        "action_url": sanitize_billing_action_url(row.get("action_url")),
        "read_at": row.get("read_at"),
        "is_read": bool(row.get("read_at")),
        "created_at": row.get("created_at"),
    }


def build_upgrade_quote(entitlement: Dict[str, Any], catalog: Dict[str, Any]) -> Dict[str, Any]:
    """
    Produces transparent PRO -> BUSINESS pricing and timing disclosure compatible
    with both Razorpay Card and UPI AutoPay recurring mandates.
    """
    biz = catalog.get("BUSINESS")
    biz_minor = int(getattr(biz, "price_monthly_minor", 99900))
    cur_plan = str(entitlement.get("plan_code") or "FREE").upper()
    cur_status = str(entitlement.get("status") or "ACTIVE").upper()
    sub_meta = entitlement.get("subscription") or {}
    has_paid_pro = cur_plan == "PRO" and str(sub_meta.get("billing_provider") or "").upper() == "RAZORPAY"
    is_beta = bool(entitlement.get("beta_grandfathered"))

    if has_paid_pro:
        disclosure = (
            f"Upgrading from PRO to BUSINESS charges {format_inr_minor(biz_minor)}/month today and starts a fresh "
            "30-day BUSINESS billing cycle immediately (no proration credit). Your existing PRO Razorpay subscription "
            "is canceled automatically ONLY after BUSINESS payment is verified — preventing duplicate charges. "
            "If BUSINESS payment fails, your active PRO access remains untouched."
        )
    elif is_beta:
        disclosure = (
            f"Upgrading to BUSINESS charges {format_inr_minor(biz_minor)}/month (Test Mode) and unlocks 20 devices, "
            "30-day telemetry history, and fleet analytics immediately upon verified capture. Your complimentary "
            "Closed Beta PRO protection is preserved if payment fails or if you later cancel BUSINESS."
        )
    else:
        disclosure = (
            f"Subscribing to BUSINESS charges {format_inr_minor(biz_minor)}/month and immediately unlocks 20 active "
            "devices, 30-day telemetry retention, Cloud Time Machine, PDF/JSON reports, and fleet analytics after "
            "verified capture."
        )

    return {
        "current_plan_code": cur_plan,
        "current_status": cur_status,
        "target_plan_code": "BUSINESS",
        "target_price_monthly_minor": biz_minor,
        "target_price_display": f"{format_inr_minor(biz_minor)}/month",
        "effective_timing": "IMMEDIATE_ON_VERIFIED_CAPTURE",
        "proration_applied": False,
        "replaces_existing_paid_pro": has_paid_pro,
        "upi_and_card_compatible": True,
        "disclosure": disclosure,
    }
