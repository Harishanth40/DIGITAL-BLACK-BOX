"""
Phase 6A — Configurable Subscription Plan Catalog, Entitlement Resolution,
Downgrade Impact Previews, & Capacity/Storage Estimation.

Design guarantees:
- All plan prices, device quotas, retention windows, and feature flags are
  configurable via environment overrides (`SUBSCRIPTION_PLANS_JSON`) or
  database `subscription_plans` rows — never hardcoded in UI templates.
- Server-side resolution is authoritative; client-supplied plan or quota
  fields are never trusted.
- Downgrades NEVER silently delete customer devices, telemetry, or incidents:
  excess active devices remain visible and revocable while new enrollments
  are blocked until usage is back within plan quota.
- Existing Closed Beta accounts retain full beta access (`beta_grandfathered`)
  until an explicitly approved migration & billing enforcement switch.
- Mock billing data is explicitly tagged `is_mock: true`; zero real payment
  processing occurs in Phase 6A.
"""

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import json
import math
import os
from typing import Any, Dict, List, Optional, Tuple

from cloud.payments import sanitize_razorpay_hosted_url

PLAN_ORDER: Tuple[str, ...] = ("FREE", "PRO", "BUSINESS")

VALID_SUBSCRIPTION_STATUSES = frozenset(
    {"ACTIVE", "TRIALING", "PAST_DUE", "CANCELED", "EXPIRED", "BETA_GRANDFATHERED"}
)

RENEWAL_WEBHOOK_GRACE_HOURS = 24


@dataclass(frozen=True)
class SubscriptionPlan:
    plan_code: str
    display_name: str
    tagline: str
    currency_code: str
    currency_symbol: str
    price_monthly: int
    price_monthly_minor: int
    max_active_devices: int
    telemetry_retention_days: int
    incident_retention_days: int
    max_incidents_per_device: int
    cloud_time_machine_enabled: bool
    forensic_pdf_export_enabled: bool
    forensic_json_export_enabled: bool
    fleet_analytics_enabled: bool
    is_paid: bool
    coming_soon_in_beta: bool
    sort_order: int
    highlights: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["highlights"] = list(self.highlights)
        d["price_display"] = f"{self.currency_symbol}{self.price_monthly}/month"
        return d


DEFAULT_PLANS: Dict[str, SubscriptionPlan] = {
    "FREE": SubscriptionPlan(
        plan_code="FREE",
        display_name="Free",
        tagline="Single-workstation reliability monitoring and incident summaries.",
        currency_code="INR",
        currency_symbol="₹",
        price_monthly=0,
        price_monthly_minor=0,
        max_active_devices=1,
        telemetry_retention_days=3,
        incident_retention_days=14,
        max_incidents_per_device=50,
        cloud_time_machine_enabled=False,
        forensic_pdf_export_enabled=False,
        forensic_json_export_enabled=False,
        fleet_analytics_enabled=False,
        is_paid=False,
        coming_soon_in_beta=False,
        sort_order=1,
        highlights=(
            "1 active monitored device",
            "3-day cloud telemetry history",
            "Basic live monitoring & incident summaries",
            "5-minute local SQLite rolling buffer on endpoint",
            "Multi-tenant RLS & revocable device keys",
        ),
    ),
    "PRO": SubscriptionPlan(
        plan_code="PRO",
        display_name="Pro",
        tagline="Multi-device forensic reconstruction and exportable evidence reports.",
        currency_code="INR",
        currency_symbol="₹",
        price_monthly=299,
        price_monthly_minor=29900,
        max_active_devices=5,
        telemetry_retention_days=14,
        incident_retention_days=90,
        max_incidents_per_device=250,
        cloud_time_machine_enabled=True,
        forensic_pdf_export_enabled=True,
        forensic_json_export_enabled=True,
        fleet_analytics_enabled=False,
        is_paid=True,
        coming_soon_in_beta=True,
        sort_order=2,
        highlights=(
            "Up to 5 active monitored devices",
            "14-day cloud telemetry history",
            "Full 5-minute Cloud Time Machine playback",
            "Downloadable PDF & JSON forensic reports",
            "Deterministic event correlation & gap analysis",
        ),
    ),
    "BUSINESS": SubscriptionPlan(
        plan_code="BUSINESS",
        display_name="Business",
        tagline="Extended retention, fleet analytics, and full forensic tooling for teams.",
        currency_code="INR",
        currency_symbol="₹",
        price_monthly=999,
        price_monthly_minor=99900,
        max_active_devices=20,
        telemetry_retention_days=30,
        incident_retention_days=180,
        max_incidents_per_device=500,
        cloud_time_machine_enabled=True,
        forensic_pdf_export_enabled=True,
        forensic_json_export_enabled=True,
        fleet_analytics_enabled=True,
        is_paid=True,
        coming_soon_in_beta=True,
        sort_order=3,
        highlights=(
            "Up to 20 active monitored devices",
            "30-day cloud telemetry history",
            "Full Cloud Time Machine & PDF/JSON forensic reports",
            "Fleet-wide reliability & storage analytics",
            "Priority retention caps (up to 500 incidents/device)",
        ),
    ),
}


def load_plan_catalog(
    db_plan_rows: Optional[List[Dict[str, Any]]] = None,
    env_override_json: Optional[str] = None,
) -> Dict[str, SubscriptionPlan]:
    """
    Loads the configurable subscription plan catalog.
    Precedence: DEFAULT_PLANS -> optional DB `subscription_plans` rows -> optional
    `SUBSCRIPTION_PLANS_JSON` environment overrides.
    """
    catalog: Dict[str, SubscriptionPlan] = dict(DEFAULT_PLANS)

    # Apply database plan rows when Phase 6A tables are deployed
    if isinstance(db_plan_rows, list):
        for row in db_plan_rows:
            if not isinstance(row, dict):
                continue
            code = str(row.get("plan_code") or "").strip().upper()
            if code not in catalog:
                continue
            base = catalog[code]
            price_minor = int(row.get("price_monthly_minor", base.price_monthly_minor))
            price_major = int(row.get("price_monthly", price_minor // 100))
            catalog[code] = SubscriptionPlan(
                plan_code=code,
                display_name=str(row.get("display_name") or base.display_name),
                tagline=str(row.get("tagline") or base.tagline),
                currency_code=str(row.get("currency_code") or base.currency_code),
                currency_symbol=base.currency_symbol,
                price_monthly=max(0, price_major),
                price_monthly_minor=max(0, price_minor),
                max_active_devices=max(1, int(row.get("max_active_devices", base.max_active_devices))),
                telemetry_retention_days=max(1, min(90, int(row.get("telemetry_retention_days", base.telemetry_retention_days)))),
                incident_retention_days=max(7, min(365, int(row.get("incident_retention_days", base.incident_retention_days)))),
                max_incidents_per_device=max(20, min(1000, int(row.get("max_incidents_per_device", base.max_incidents_per_device)))),
                cloud_time_machine_enabled=bool(row.get("cloud_time_machine_enabled", base.cloud_time_machine_enabled)),
                forensic_pdf_export_enabled=bool(row.get("forensic_pdf_export_enabled", base.forensic_pdf_export_enabled)),
                forensic_json_export_enabled=bool(row.get("forensic_json_export_enabled", base.forensic_json_export_enabled)),
                fleet_analytics_enabled=bool(row.get("fleet_analytics_enabled", base.fleet_analytics_enabled)),
                is_paid=price_major > 0,
                coming_soon_in_beta=not bool(row.get("is_publicly_selectable", not base.coming_soon_in_beta)),
                sort_order=int(row.get("sort_order", base.sort_order)),
                highlights=base.highlights,
            )

    raw_json = (
        env_override_json
        if env_override_json is not None
        else os.environ.get("SUBSCRIPTION_PLANS_JSON", "")
    ).strip()
    if raw_json:
        try:
            overrides = json.loads(raw_json)
            if isinstance(overrides, dict):
                for raw_code, patch in overrides.items():
                    code = str(raw_code).strip().upper()
                    if code not in catalog or not isinstance(patch, dict):
                        continue
                    base = catalog[code]
                    price_major = max(0, int(patch.get("price_monthly", base.price_monthly)))
                    catalog[code] = SubscriptionPlan(
                        plan_code=code,
                        display_name=str(patch.get("display_name", base.display_name)),
                        tagline=str(patch.get("tagline", base.tagline)),
                        currency_code=str(patch.get("currency_code", base.currency_code)),
                        currency_symbol=str(patch.get("currency_symbol", base.currency_symbol)),
                        price_monthly=price_major,
                        price_monthly_minor=price_major * 100,
                        max_active_devices=max(1, int(patch.get("max_active_devices", base.max_active_devices))),
                        telemetry_retention_days=max(1, min(90, int(patch.get("telemetry_retention_days", base.telemetry_retention_days)))),
                        incident_retention_days=max(7, min(365, int(patch.get("incident_retention_days", base.incident_retention_days)))),
                        max_incidents_per_device=max(20, min(1000, int(patch.get("max_incidents_per_device", base.max_incidents_per_device)))),
                        cloud_time_machine_enabled=bool(patch.get("cloud_time_machine_enabled", base.cloud_time_machine_enabled)),
                        forensic_pdf_export_enabled=bool(patch.get("forensic_pdf_export_enabled", base.forensic_pdf_export_enabled)),
                        forensic_json_export_enabled=bool(patch.get("forensic_json_export_enabled", base.forensic_json_export_enabled)),
                        fleet_analytics_enabled=bool(patch.get("fleet_analytics_enabled", base.fleet_analytics_enabled)),
                        is_paid=price_major > 0,
                        coming_soon_in_beta=bool(patch.get("coming_soon_in_beta", base.coming_soon_in_beta)),
                        sort_order=int(patch.get("sort_order", base.sort_order)),
                        highlights=tuple(patch.get("highlights")) if isinstance(patch.get("highlights"), list) else base.highlights,
                    )
        except (ValueError, TypeError):
            pass

    return catalog


def ordered_plans(catalog: Optional[Dict[str, SubscriptionPlan]] = None) -> List[Dict[str, Any]]:
    cat = catalog or load_plan_catalog()
    plans = sorted(cat.values(), key=lambda p: p.sort_order)
    return [p.to_dict() for p in plans]


def _parse_iso_dt_utc(raw_val: Any) -> Optional[datetime]:
    if raw_val is None or str(raw_val).strip() == "":
        return None
    try:
        iso = str(raw_val).strip()
        if iso.endswith("Z"):
            iso = iso[:-1] + "+00:00"
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _is_override_active(override_row: Dict[str, Any], now_utc: Optional[datetime] = None) -> bool:
    """
    Returns True iff the override has no expires_at or expires strictly in the future.
    Malformed expires_at strings fail closed (return False).
    """
    raw_exp = override_row.get("expires_at")
    if raw_exp is None or str(raw_exp).strip() == "":
        return True
    exp_dt = _parse_iso_dt_utc(raw_exp)
    if exp_dt is None:
        return False
    ref = now_utc or datetime.now(timezone.utc)
    return exp_dt > ref


def resolve_user_entitlements(
    subscription_row: Optional[Dict[str, Any]],
    *,
    active_device_count: int = 0,
    revoked_device_count: int = 0,
    override_row: Optional[Dict[str, Any]] = None,
    catalog: Optional[Dict[str, SubscriptionPlan]] = None,
    enforcement_mode: str = "beta_grandfather",
    phase6a_tables_deployed: bool = False,
    lookup_failed: bool = False,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Computes an account's authoritative server-side entitlements (mirrors PostgreSQL
    `get_effective_entitlements` time-aware lifecycle rules):

    - `lookup_failed=True` -> fail closed to `FREE` with zero overrides/premium features.
    - `BETA_GRANDFATHERED` -> always retains at least complimentary `PRO` access.
    - `ACTIVE` / `TRIALING` on `RAZORPAY`:
      - Entitled to `plan_code` while `current_period_end` is null or `> now_utc`.
      - If `current_period_end <= now_utc`:
        - Immediately degrades to `FREE` (or `PRO` if beta) when `cancel_at_period_end=True`,
          `provider_status in ('HALTED','CANCELLED','COMPLETED','EXPIRED')`, or >24h past period end.
        - Otherwise retains `plan_code` inside the 24h webhook/reconciliation grace buffer.
    - `PAST_DUE` / `CANCELED`:
      - Preserves already-paid `plan_code` while `current_period_end > now_utc`!
      - Immediately degrades non-destructively to `FREE` (or `PRO` if beta) once `current_period_end <= now_utc`
        (or if `current_period_end` is absent).
    - `EXPIRED` -> degrades non-destructively to `FREE` (or `PRO` if beta).
    """
    cat = catalog or load_plan_catalog()
    mode = (enforcement_mode or "beta_grandfather").strip().lower()
    active_cnt = max(0, int(active_device_count or 0))
    revoked_cnt = max(0, int(revoked_device_count or 0))
    ref_now = now_utc or datetime.now(timezone.utc)

    in_renewal_grace = False
    needs_reconciliation = False
    paid_access_through_end = False
    remaining_days = 0
    can_cancel = False
    renewal_retry_in_progress = False

    if lookup_failed:
        plan_code = "FREE"
        status = "ACTIVE"
        beta_grandfathered = False
        source = "lookup_failed_fail_closed"
        override_row = None
        sub_meta: Dict[str, Any] = {
            "billing_provider": "NONE",
            "provider_status": "NONE",
            "current_period_start": None,
            "current_period_end": None,
            "next_billing_at": None,
            "canceled_at": None,
            "cancel_at_period_end": False,
            "downgrade_target_plan_code": None,
            "renewal_count": 0,
            "payment_retry_url": None,
            "last_failure_code": "",
            "last_failure_reason": "",
            "superseded_cancel_status": "NONE",
            "superseded_cancel_pending": False,
            "last_reconciled_at": None,
            "remaining_days": 0,
            "paid_access_active_through_period_end": False,
            "in_renewal_grace_window": False,
            "needs_reconciliation": False,
            "can_cancel": False,
            "renewal_retry_in_progress": False,
        }
    elif not subscription_row:
        if mode == "enforce" or phase6a_tables_deployed:
            plan_code = "FREE"
            status = "ACTIVE"
            beta_grandfathered = False
            source = (
                "missing_subscription_fail_closed"
                if phase6a_tables_deployed
                else "default_free_enforced"
            )
        else:
            plan_code = "PRO"
            status = "BETA_GRANDFATHERED"
            beta_grandfathered = True
            source = "closed_beta_grandfathered"
        sub_meta = {
            "billing_provider": "BETA_COMPLIMENTARY" if beta_grandfathered else "NONE",
            "provider_status": "NONE",
            "current_period_start": None,
            "current_period_end": None,
            "next_billing_at": None,
            "canceled_at": None,
            "cancel_at_period_end": False,
            "downgrade_target_plan_code": None,
            "renewal_count": 0,
            "payment_retry_url": None,
            "last_failure_code": "",
            "last_failure_reason": "",
            "superseded_cancel_status": "NONE",
            "superseded_cancel_pending": False,
            "last_reconciled_at": None,
            "remaining_days": 0,
            "paid_access_active_through_period_end": False,
            "in_renewal_grace_window": False,
            "needs_reconciliation": False,
            "can_cancel": False,
            "renewal_retry_in_progress": False,
        }
    else:
        raw_code = str(subscription_row.get("plan_code") or "FREE").strip().upper()
        raw_status = str(subscription_row.get("status") or "ACTIVE").strip().upper()
        if raw_status not in VALID_SUBSCRIPTION_STATUSES:
            raw_status = "CANCELED"
        beta_grandfathered = bool(subscription_row.get("beta_grandfathered")) or (
            raw_status == "BETA_GRANDFATHERED"
        )
        billing_provider = str(subscription_row.get("billing_provider") or "NONE").strip().upper()
        provider_status = str(subscription_row.get("provider_status") or "NONE").strip().upper()
        superseded_cancel_status = str(subscription_row.get("superseded_cancel_status") or "NONE").strip().upper()
        superseded_cancel_pending = superseded_cancel_status in ("PENDING", "RETRY_PENDING")
        cancel_at_end = bool(subscription_row.get("cancel_at_period_end", False))
        period_end_dt = _parse_iso_dt_utc(subscription_row.get("current_period_end"))
        last_rec_dt = _parse_iso_dt_utc(subscription_row.get("last_reconciled_at"))

        if period_end_dt is not None and period_end_dt > ref_now:
            remaining_sec = (period_end_dt - ref_now).total_seconds()
            remaining_days = max(1, int(math.ceil(remaining_sec / 86400.0)))

        eff_status = raw_status
        if raw_status == "BETA_GRANDFATHERED":
            plan_code = raw_code if raw_code in ("PRO", "BUSINESS") else "PRO"
        elif raw_status in ("ACTIVE", "TRIALING") and raw_code in cat:
            if billing_provider == "RAZORPAY" and raw_code in ("PRO", "BUSINESS"):
                if period_end_dt is None:
                    # Paid Razorpay subscription without a valid paid period end fails closed immediately!
                    plan_code = "PRO" if beta_grandfathered else "FREE"
                    eff_status = "BETA_GRANDFATHERED" if beta_grandfathered else "EXPIRED"
                    needs_reconciliation = True
                elif period_end_dt <= ref_now:
                    grace_cutoff = ref_now - timedelta(hours=RENEWAL_WEBHOOK_GRACE_HOURS)
                    # Strict 24h webhook/reconciliation grace ONLY for ACTIVE auto-renewing subs
                    # with provider_status == 'ACTIVE' and cancel_at_period_end == False
                    if (
                        raw_status == "ACTIVE"
                        and provider_status == "ACTIVE"
                        and not cancel_at_end
                        and period_end_dt > grace_cutoff
                    ):
                        plan_code = raw_code
                        in_renewal_grace = True
                        needs_reconciliation = True
                    else:
                        plan_code = "PRO" if beta_grandfathered else "FREE"
                        eff_status = "BETA_GRANDFATHERED" if beta_grandfathered else "EXPIRED"
                        needs_reconciliation = True
                else:
                    plan_code = raw_code
                    if cancel_at_end:
                        paid_access_through_end = True
            else:
                plan_code = raw_code
        elif raw_status in ("PAST_DUE", "CANCELED") and raw_code in cat:
            # Preserve already-paid access until current_period_end; degrade immediately after expiry!
            if period_end_dt is not None and period_end_dt > ref_now:
                plan_code = raw_code
                paid_access_through_end = True
            else:
                plan_code = "PRO" if beta_grandfathered else "FREE"
                if beta_grandfathered:
                    eff_status = "BETA_GRANDFATHERED"
                if billing_provider == "RAZORPAY":
                    needs_reconciliation = True
        else:
            plan_code = "PRO" if beta_grandfathered else "FREE"
            if beta_grandfathered:
                eff_status = "BETA_GRANDFATHERED"

        if billing_provider == "RAZORPAY" and (
            provider_status in ("PENDING", "HALTED") or superseded_cancel_pending
        ):
            needs_reconciliation = True
        if needs_reconciliation and not superseded_cancel_pending and last_rec_dt is not None and (ref_now - last_rec_dt) < timedelta(minutes=5):
            needs_reconciliation = False

        renewal_retry_in_progress = (
            billing_provider == "RAZORPAY"
            and raw_status == "PAST_DUE"
            and provider_status == "PENDING"
        )
        can_cancel = (
            billing_provider == "RAZORPAY"
            and raw_status in ("ACTIVE", "PAST_DUE")
            and not cancel_at_end
            and eff_status != "EXPIRED"
        )

        status = eff_status
        source = "database_subscription"
        sub_meta = {
            "billing_provider": billing_provider,
            "provider_status": provider_status,
            "current_period_start": subscription_row.get("current_period_start"),
            "current_period_end": subscription_row.get("current_period_end"),
            "next_billing_at": None if cancel_at_end else subscription_row.get("next_billing_at"),
            "canceled_at": subscription_row.get("canceled_at"),
            "cancel_at_period_end": cancel_at_end,
            "downgrade_target_plan_code": subscription_row.get("downgrade_target_plan_code"),
            "renewal_count": max(0, int(subscription_row.get("renewal_count") or 0)),
            "payment_retry_url": sanitize_razorpay_hosted_url(subscription_row.get("payment_retry_url")),
            "last_failure_code": str(subscription_row.get("last_failure_code") or "")[:80],
            "last_failure_reason": str(subscription_row.get("last_failure_reason") or "")[:300],
            "superseded_cancel_status": superseded_cancel_status,
            "superseded_cancel_pending": superseded_cancel_pending,
            "last_reconciled_at": subscription_row.get("last_reconciled_at"),
            "remaining_days": remaining_days,
            "paid_access_active_through_period_end": paid_access_through_end,
            "in_renewal_grace_window": in_renewal_grace,
            "needs_reconciliation": needs_reconciliation,
            "can_cancel": can_cancel,
            "renewal_retry_in_progress": renewal_retry_in_progress,
        }

    plan = cat.get(plan_code, cat["FREE"])

    max_devices = plan.max_active_devices
    tel_days = plan.telemetry_retention_days
    inc_days = plan.incident_retention_days
    max_inc = plan.max_incidents_per_device
    time_machine = plan.cloud_time_machine_enabled
    pdf_export = plan.forensic_pdf_export_enabled
    json_export = plan.forensic_json_export_enabled
    fleet_analytics = plan.fleet_analytics_enabled

    if isinstance(override_row, dict) and _is_override_active(override_row):
        if override_row.get("max_active_devices") is not None:
            max_devices = max(1, int(override_row["max_active_devices"]))
        if override_row.get("telemetry_retention_days") is not None:
            tel_days = max(1, min(90, int(override_row["telemetry_retention_days"])))
        if override_row.get("incident_retention_days") is not None:
            inc_days = max(7, min(365, int(override_row["incident_retention_days"])))
        if override_row.get("max_incidents_per_device") is not None:
            max_inc = max(20, min(1000, int(override_row["max_incidents_per_device"])))
        if override_row.get("cloud_time_machine_enabled") is not None:
            time_machine = bool(override_row["cloud_time_machine_enabled"])
        if override_row.get("forensic_pdf_export_enabled") is not None:
            pdf_export = bool(override_row["forensic_pdf_export_enabled"])
        if override_row.get("forensic_json_export_enabled") is not None:
            json_export = bool(override_row["forensic_json_export_enabled"])
        if override_row.get("fleet_analytics_enabled") is not None:
            fleet_analytics = bool(override_row["fleet_analytics_enabled"])

    over_quota = active_cnt > max_devices
    excess_devices = max(0, active_cnt - max_devices)
    remaining_slots = max(0, max_devices - active_cnt)
    can_enroll_new_device = active_cnt < max_devices

    return {
        "plan_code": plan.plan_code,
        "plan_name": plan.display_name,
        "price_monthly": plan.price_monthly,
        "currency_code": plan.currency_code,
        "currency_symbol": plan.currency_symbol,
        "price_display": f"{plan.currency_symbol}{plan.price_monthly}/month",
        "status": status,
        "beta_grandfathered": beta_grandfathered,
        "enforcement_mode": mode,
        "entitlement_source": source,
        "is_mock_billing": True,
        "payments_enabled": False,
        "limits": {
            "max_active_devices": max_devices,
            "telemetry_retention_days": tel_days,
            "incident_retention_days": inc_days,
            "max_incidents_per_device": max_inc,
        },
        "features": {
            "cloud_time_machine": time_machine,
            "forensic_pdf_export": pdf_export,
            "forensic_json_export": json_export,
            "fleet_analytics": fleet_analytics,
        },
        "usage": {
            "active_devices": active_cnt,
            "revoked_devices": revoked_cnt,
            "max_active_devices": max_devices,
            "remaining_device_slots": remaining_slots,
            "utilization_percent": round(min(100.0, (active_cnt / max(1, max_devices)) * 100.0), 1),
            "over_device_quota": over_quota,
            "excess_active_devices": excess_devices,
            "can_enroll_new_device": can_enroll_new_device,
        },
        "subscription": sub_meta,
    }


def clamp_time_range_days_for_plan(
    requested_range_key: str,
    entitlement: Dict[str, Any],
) -> Tuple[str, int, bool]:
    """
    Enforces plan telemetry history window without silently deleting stored rows.
    Returns (effective_range_key, max_allowed_days, was_clamped).
    """
    max_days = max(1, int(entitlement["limits"]["telemetry_retention_days"]))
    key = (requested_range_key or "1h").strip().lower()
    requested_days_map = {
        "1h": 0,
        "24h": 1,
        "3d": 3,
        "7d": 7,
        "14d": 14,
        "30d": 30,
        "retention": max_days,
    }
    req_days = requested_days_map.get(key, 1)
    if req_days > max_days:
        return "retention", max_days, True
    return key, max_days, False


def build_plan_change_preview(
    current_entitlement: Dict[str, Any],
    target_plan_code: str,
    catalog: Optional[Dict[str, SubscriptionPlan]] = None,
) -> Dict[str, Any]:
    """
    Builds a strictly read-only, non-mutating Upgrade or Downgrade preview.
    Explicitly details device quota impact and confirms zero silent data deletion.
    """
    cat = catalog or load_plan_catalog()
    target_code = (target_plan_code or "").strip().upper()
    if target_code not in cat:
        raise ValueError(f"Unknown subscription plan: {target_plan_code}")

    cur_code = current_entitlement["plan_code"]
    cur_plan = cat.get(cur_code, cat["FREE"])
    target_plan = cat[target_code]
    active_devices = int(current_entitlement["usage"]["active_devices"])

    if target_plan.sort_order > cur_plan.sort_order:
        direction = "UPGRADE"
    elif target_plan.sort_order < cur_plan.sort_order:
        direction = "DOWNGRADE"
    else:
        direction = "CURRENT"

    excess_on_target = max(0, active_devices - target_plan.max_active_devices)
    over_limit_on_target = excess_on_target > 0

    feature_labels = (
        ("cloud_time_machine", "Full 5-Minute Cloud Time Machine", target_plan.cloud_time_machine_enabled),
        ("forensic_pdf_export", "Forensic PDF Report Export", target_plan.forensic_pdf_export_enabled),
        ("forensic_json_export", "Forensic JSON Report Export", target_plan.forensic_json_export_enabled),
        ("fleet_analytics", "Fleet Reliability & Storage Analytics", target_plan.fleet_analytics_enabled),
    )
    gained: List[str] = []
    restricted: List[str] = []
    cur_features = current_entitlement["features"]
    for key, label, target_enabled in feature_labels:
        cur_enabled = bool(cur_features.get(key, False))
        if target_enabled and not cur_enabled:
            gained.append(label)
        elif cur_enabled and not target_enabled:
            restricted.append(label)

    cur_days = int(current_entitlement["limits"]["telemetry_retention_days"])
    cur_inc_days = int(current_entitlement["limits"].get("incident_retention_days", cur_plan.incident_retention_days))
    cur_max_dev = int(current_entitlement["limits"]["max_active_devices"])
    price_delta = target_plan.price_monthly - cur_plan.price_monthly
    if price_delta > 0:
        price_delta_display = f"+{target_plan.currency_symbol}{price_delta}/month"
    elif price_delta < 0:
        price_delta_display = f"-{target_plan.currency_symbol}{abs(price_delta)}/month"
    else:
        price_delta_display = f"{target_plan.currency_symbol}0/month"
    notes: List[str] = [
        "Preview only — no real payment is collected and your active subscription is not modified during Closed Beta."
    ]
    if direction == "DOWNGRADE":
        notes.append(
            "Zero silent data deletion: existing devices, historical telemetry, and incident snapshots are NEVER automatically deleted on downgrade."
        )
        if over_limit_on_target:
            notes.append(
                f"Active device quota exceeded on {target_plan.display_name}: you currently have {active_devices} active device(s) vs. {target_plan.max_active_devices} allowed. Existing devices stay readable, but pairing new devices is blocked until you revoke {excess_on_target} device(s) or upgrade."
            )
        if target_plan.telemetry_retention_days < cur_days:
            notes.append(
                f"Viewable telemetry history window narrows from {cur_days} day(s) to {target_plan.telemetry_retention_days} day(s); older stored batches remain untouched until you run retention cleanup or upgrade."
            )
    elif direction == "UPGRADE":
        if target_plan.coming_soon_in_beta:
            notes.append(
                f"{target_plan.display_name} ({target_plan.currency_symbol}{target_plan.price_monthly}/month) is marked Coming Soon during Closed Beta — billing checkout launches in Phase 6B."
            )

    return {
        "is_mock_preview": True,
        "payments_enabled": False,
        "direction": direction,
        "current_plan_code": cur_code,
        "current_plan": {
            "plan_code": cur_plan.plan_code,
            "display_name": cur_plan.display_name,
            "price_monthly": cur_plan.price_monthly,
            "currency_code": cur_plan.currency_code,
            "currency_symbol": cur_plan.currency_symbol,
            "price_display": f"{cur_plan.currency_symbol}{cur_plan.price_monthly}/month",
            "max_active_devices": cur_max_dev,
            "telemetry_retention_days": cur_days,
            "incident_retention_days": cur_inc_days,
        },
        "target_plan_code": target_plan.plan_code,
        "target_plan": target_plan.to_dict(),
        "current_price_monthly": cur_plan.price_monthly,
        "target_price_monthly": target_plan.price_monthly,
        "price_delta_monthly": price_delta,
        "price_delta_display": price_delta_display,
        "device_limit_delta": target_plan.max_active_devices - cur_max_dev,
        "retention_days_delta": target_plan.telemetry_retention_days - cur_days,
        "incident_retention_days_delta": target_plan.incident_retention_days - cur_inc_days,
        "active_devices": active_devices,
        "over_device_limit_on_target": over_limit_on_target,
        "excess_devices_on_target": excess_on_target,
        "features_gained": gained,
        "features_restricted": restricted,
        "preserves_existing_data": True,
        "notes": notes,
    }


def estimate_plan_storage_and_capacity(
    plan: SubscriptionPlan,
    incidents_per_device_per_month: float = 4.0,
) -> Dict[str, Any]:
    """
    Deterministic Supabase storage & Edge Function capacity estimator per active
    always-on device (1 minute-aggregated batch/min = 1,440 rows/day).
    Includes PostgreSQL heap + btree index overhead (~620 bytes/batch row;
    ~135 KB per incident with 5-minute snapshot JSONB & events).
    """
    batches_per_day = 1440
    bytes_per_batch_with_idx = 620
    bytes_per_incident_bundle = 135 * 1024  # incident + events + 5-min telemetry_series JSONB

    batch_rows_per_device = batches_per_day * plan.telemetry_retention_days
    batch_mb_per_device = (batch_rows_per_device * bytes_per_batch_with_idx) / (1024 * 1024)

    expected_incidents = min(
        plan.max_incidents_per_device,
        incidents_per_device_per_month * (plan.incident_retention_days / 30.0),
    )
    incident_mb_per_device = (expected_incidents * bytes_per_incident_bundle) / (1024 * 1024)
    total_mb_per_device = batch_mb_per_device + incident_mb_per_device
    max_plan_mb = total_mb_per_device * plan.max_active_devices
    ingest_calls_per_device_month = batches_per_day * 30  # ~43,200/month if 24/7 online

    return {
        "plan_code": plan.plan_code,
        "max_active_devices": plan.max_active_devices,
        "telemetry_retention_days": plan.telemetry_retention_days,
        "batch_rows_per_device": batch_rows_per_device,
        "telemetry_mb_per_device": round(batch_mb_per_device, 2),
        "incident_mb_per_device": round(incident_mb_per_device, 2),
        "total_mb_per_device": round(total_mb_per_device, 2),
        "max_account_mb": round(max_plan_mb, 2),
        "ingest_edge_calls_per_device_month_24x7": ingest_calls_per_device_month,
    }
