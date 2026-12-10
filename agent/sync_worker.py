import json
import logging
import time
from typing import Any, Dict, List, Optional

import database
from agent.credentials import DeviceCredentialStore
from agent.sync_buffer import sanitize_payload
from cloud.config import CloudConfig
from cloud.supabase_client import SupabaseClient, SupabaseError

logger = logging.getLogger("digital_black_box.sync_worker")

MAX_BATCH_PAYLOAD_BYTES = 200_000  # Keep safely under 256 KiB Edge Function cap


def _is_simulated_envelope(item: Dict[str, Any]) -> bool:
    payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    if data.get("is_simulated") is True:
        return True
    if str(data.get("origin", "")).upper() == "SIMULATED":
        return True
    if str(data.get("verification_status", "")).upper() == "SIMULATED":
        return True
    if str(data.get("id", "")).upper().startswith("SIM"):
        return True
    if "SIMULATED" in str(data.get("title", "")).upper():
        return True
    if str(data.get("source", "")).upper() == "SIMULATION":
        return True
    return False


class CloudSyncWorker:
    """
    Offline-first cloud synchronization worker draining the local SQLite `sync_queue`.

    Properties:
    - Disabled by default unless `enabled=True` AND valid paired credentials exist.
    - Batches pending/retryable items with payload-size budgeting.
    - Applies exponential backoff on transient failures (network errors, 429, 5xx).
    - Removes queue entries ONLY upon explicit idempotency-key acknowledgement.
    - Never uploads simulated data or sensitive fields.
    - Pauses cleanly without discarding data if device credentials are revoked (401/403).
    """

    def __init__(
        self,
        credential_store: DeviceCredentialStore,
        db_path: Optional[str] = None,
        enabled: bool = False,
        batch_size: int = 25,
        base_backoff_seconds: float = 5.0,
        max_backoff_seconds: float = 300.0,
        ingest_url_override: str = "",
        supabase_client: Optional[SupabaseClient] = None,
    ) -> None:
        self.credential_store = credential_store
        self.db_path = db_path
        self.enabled = bool(enabled)
        self.batch_size = max(1, min(50, int(batch_size)))
        self.base_backoff_seconds = max(1.0, float(base_backoff_seconds))
        self.max_backoff_seconds = max(self.base_backoff_seconds, float(max_backoff_seconds))
        self.ingest_url_override = (ingest_url_override or "").strip().rstrip("/")
        self.client = supabase_client or SupabaseClient(CloudConfig.from_env())

        self.auth_revoked: bool = False
        self.last_sync_at: Optional[float] = None
        self.last_error: str = ""

    def compute_backoff(self, current_retry_count: int) -> float:
        exponent = max(0, min(10, int(current_retry_count)))
        return min(self.max_backoff_seconds, self.base_backoff_seconds * (2 ** exponent))

    def _fit_size_budget(self, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        selected: List[Dict[str, Any]] = []
        running_bytes = 64
        for row in rows:
            wire_item = {
                "idempotency_key": row["idempotency_key"],
                "payload_type": row["payload_type"],
                "payload": sanitize_payload(row["payload"]),
            }
            encoded_len = len(json.dumps(wire_item).encode("utf-8"))
            if selected and (running_bytes + encoded_len) > MAX_BATCH_PAYLOAD_BYTES:
                break
            selected.append({"row": row, "wire": wire_item})
            running_bytes += encoded_len
        return selected

    def sync_once(self, now_ts: Optional[float] = None) -> Dict[str, Any]:
        now = float(now_ts) if now_ts is not None else time.time()

        if not self.enabled:
            return {"status": "DISABLED", "acknowledged": 0, "rejected": 0, "retried": 0}

        creds = self.credential_store.load()
        if not creds:
            return {"status": "UNPAIRED", "acknowledged": 0, "rejected": 0, "retried": 0}

        if self.auth_revoked:
            return {
                "status": "AUTH_REVOKED",
                "acknowledged": 0,
                "rejected": 0,
                "retried": 0,
                "error": self.last_error,
            }

        ready_rows = database.get_sync_batch_ready(
            limit=self.batch_size, now_ts=now, db_path=self.db_path
        )
        if not ready_rows:
            return {"status": "IDLE", "acknowledged": 0, "rejected": 0, "retried": 0}

        # Filter out any simulated payloads locally before transmitting
        simulated_rejects: Dict[str, str] = {}
        clean_rows: List[Dict[str, Any]] = []
        for row in ready_rows:
            if _is_simulated_envelope(row):
                simulated_rejects[row["idempotency_key"]] = "LOCAL_SIMULATED_BLOCKED"
            else:
                clean_rows.append(row)

        if simulated_rejects:
            database.mark_sync_keys_rejected(
                simulated_rejects, now_ts=now, db_path=self.db_path
            )

        if not clean_rows:
            return {
                "status": "REJECTED_LOCAL",
                "acknowledged": 0,
                "rejected": len(simulated_rejects),
                "retried": 0,
            }

        budgeted = self._fit_size_budget(clean_rows)
        rows_sent = [entry["row"] for entry in budgeted]
        wire_items = [entry["wire"] for entry in budgeted]
        ids_sent = [r["id"] for r in rows_sent]
        max_retry = max((int(r.get("retry_count", 0)) for r in rows_sent), default=0)

        ingest_url = self.ingest_url_override or creds["ingest_url"]
        device_secret = creds["device_secret"]

        try:
            status_code, resp_headers, body = self.client.ingest_batch(
                ingest_url=ingest_url,
                device_secret=device_secret,
                items=wire_items,
            )
        except SupabaseError as exc:
            backoff = self.compute_backoff(max_retry)
            self.last_error = exc.message
            database.schedule_sync_retry(
                ids_sent,
                backoff_seconds=backoff,
                error_message=exc.message,
                now_ts=now,
                db_path=self.db_path,
            )
            return {
                "status": "OFFLINE_RETRY",
                "acknowledged": 0,
                "rejected": len(simulated_rejects),
                "retried": len(ids_sent),
                "backoff_seconds": backoff,
                "error": exc.message,
            }

        # 200 OK -> Acknowledgement-based queue cleanup
        if 200 <= status_code < 300:
            ack_keys = list(body.get("acknowledged_keys") or [])
            dup_keys = list(body.get("duplicate_keys") or [])
            rejected_list = list(body.get("rejected") or [])

            acked_count = database.acknowledge_sync_keys(
                ack_keys, remove_acknowledged=True, db_path=self.db_path
            )

            rej_map: Dict[str, str] = {}
            for rej in rejected_list:
                if isinstance(rej, dict) and rej.get("idempotency_key"):
                    rej_map[str(rej["idempotency_key"])] = str(
                        rej.get("reason") or "REJECTED_BY_SERVER"
                    )
            rej_count = database.mark_sync_keys_rejected(
                rej_map, now_ts=now, db_path=self.db_path
            )

            # Retry any sent item that was neither acknowledged nor explicitly rejected
            handled_keys = set(ack_keys) | set(rej_map.keys())
            unhandled_ids = [
                r["id"] for r in rows_sent if r["idempotency_key"] not in handled_keys
            ]
            if unhandled_ids:
                database.schedule_sync_retry(
                    unhandled_ids,
                    backoff_seconds=self.compute_backoff(max_retry),
                    error_message="Unacknowledged by server",
                    now_ts=now,
                    db_path=self.db_path,
                )

            self.last_sync_at = now
            self.last_error = ""
            return {
                "status": "OK",
                "acknowledged": acked_count,
                "duplicates": len(dup_keys),
                "rejected": rej_count + len(simulated_rejects),
                "retried": len(unhandled_ids),
            }

        # 401 / 403 -> Credentials revoked or device disabled: pause sync without dropping local queue
        if status_code in (401, 403):
            err_msg = str(body.get("error") or f"Credential rejected (HTTP {status_code})")
            self.auth_revoked = True
            self.last_error = err_msg
            backoff = self.max_backoff_seconds
            database.schedule_sync_retry(
                ids_sent,
                backoff_seconds=backoff,
                error_message=err_msg,
                now_ts=now,
                db_path=self.db_path,
            )
            logger.warning("Cloud sync paused due to credential rejection: %s", err_msg)
            return {
                "status": "AUTH_REVOKED",
                "http_status": status_code,
                "acknowledged": 0,
                "rejected": len(simulated_rejects),
                "retried": len(ids_sent),
                "error": err_msg,
            }

        # 429 Too Many Requests -> Honor Retry-After or exponential backoff
        if status_code == 429:
            retry_after_raw = resp_headers.get("retry-after", "")
            try:
                backoff = max(float(retry_after_raw), self.compute_backoff(max_retry))
            except ValueError:
                backoff = self.compute_backoff(max_retry)
            err_msg = str(body.get("error") or "Rate limited (HTTP 429)")
            self.last_error = err_msg
            database.schedule_sync_retry(
                ids_sent,
                backoff_seconds=backoff,
                error_message=err_msg,
                now_ts=now,
                db_path=self.db_path,
            )
            return {
                "status": "RATE_LIMITED",
                "http_status": 429,
                "acknowledged": 0,
                "rejected": len(simulated_rejects),
                "retried": len(ids_sent),
                "backoff_seconds": backoff,
                "error": err_msg,
            }

        # 5xx or other transient failure -> exponential backoff
        backoff = self.compute_backoff(max_retry)
        err_msg = str(body.get("error") or f"HTTP {status_code}")
        self.last_error = err_msg
        database.schedule_sync_retry(
            ids_sent,
            backoff_seconds=backoff,
            error_message=err_msg,
            now_ts=now,
            db_path=self.db_path,
        )
        return {
            "status": "RETRY_SCHEDULED",
            "http_status": status_code,
            "acknowledged": 0,
            "rejected": len(simulated_rejects),
            "retried": len(ids_sent),
            "backoff_seconds": backoff,
            "error": err_msg,
        }
