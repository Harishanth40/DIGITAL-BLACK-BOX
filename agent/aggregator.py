from typing import Any, Dict, Iterable, List, Optional, Set


class _Bucket:
    __slots__ = (
        "stamps", "n", "cpu_sum", "cpu_max", "mem_sum", "mem_max",
        "disk_sum", "disk_max", "net_sent", "net_recv",
    )

    def __init__(self) -> None:
        self.stamps: Set[float] = set()
        self.n = 0
        self.cpu_sum = self.mem_sum = self.disk_sum = 0.0
        self.cpu_max = self.mem_max = self.disk_max = 0.0
        self.net_sent = 0
        self.net_recv = 0


class MinuteAggregator:
    """
    Clock-aligned telemetry aggregation for cloud upload.

    Samples are grouped into wall-clock buckets (default 60 s, aligned to the epoch) so
    every uploaded batch covers a predictable, non-overlapping window regardless of how
    irregular the individual sample spacing was. Properties:

    * ``sample_count`` is the *true* number of samples in the bucket, so slow or
      irregular sampling is visible rather than hidden.
    * Averages are per-sample means; maxima, and network byte counters, are exact.
    * A bucket is only emitted after its end time has passed, so a batch is never
      partial. Unflushed buckets can be rebuilt from the local SQLite rolling buffer
      after a crash or restart (``add`` ignores duplicate timestamps), so no offline
      data is discarded.
    * The bucket start is the idempotency anchor: re-emitting a bucket is harmless.
    """

    def __init__(self, bucket_seconds: int = 60, keep_flushed: int = 720) -> None:
        self.bucket_seconds = max(10, int(bucket_seconds))
        self._keep_flushed = max(10, int(keep_flushed))
        self._buckets: Dict[int, _Bucket] = {}
        self._flushed: Set[int] = set()

    def bucket_start(self, ts: float) -> int:
        return int(float(ts) // self.bucket_seconds) * self.bucket_seconds

    def add(self, sample: Dict[str, Any]) -> bool:
        ts = float(sample["timestamp"])
        key = self.bucket_start(ts)
        if key in self._flushed:
            return False
        bucket = self._buckets.setdefault(key, _Bucket())
        stamp = round(ts, 3)
        if stamp in bucket.stamps:
            return False
        bucket.stamps.add(stamp)
        cpu = float(sample["cpu_percent"])
        mem = float(sample["memory_percent"])
        disk = float(sample["disk_percent"])
        bucket.n += 1
        bucket.cpu_sum += cpu
        bucket.mem_sum += mem
        bucket.disk_sum += disk
        bucket.cpu_max = max(bucket.cpu_max, cpu)
        bucket.mem_max = max(bucket.mem_max, mem)
        bucket.disk_max = max(bucket.disk_max, disk)
        bucket.net_sent += max(0, int(sample.get("net_sent", 0) or 0))
        bucket.net_recv += max(0, int(sample.get("net_recv", 0) or 0))
        return True

    def add_many(self, samples: Iterable[Dict[str, Any]]) -> int:
        return sum(1 for s in samples if self.add(s))

    def _summary(self, key: int) -> Dict[str, Any]:
        b = self._buckets[key]
        n = max(1, b.n)
        return {
            "window_start": float(key),
            "window_end": float(key + self.bucket_seconds),
            "bucket_seconds": self.bucket_seconds,
            "sample_count": b.n,
            "cpu_avg": round(b.cpu_sum / n, 1),
            "cpu_max": round(b.cpu_max, 1),
            "memory_avg": round(b.mem_sum / n, 1),
            "memory_max": round(b.mem_max, 1),
            "disk_avg": round(b.disk_sum / n, 1),
            "disk_max": round(b.disk_max, 1),
            "net_sent_bytes": int(b.net_sent),
            "net_recv_bytes": int(b.net_recv),
        }

    def closed_summaries(self, now_ts: float) -> List[Dict[str, Any]]:
        """Summaries for every non-empty bucket whose window has fully elapsed."""
        out: List[Dict[str, Any]] = []
        for key in sorted(self._buckets):
            if key in self._flushed:
                continue
            if key + self.bucket_seconds <= float(now_ts) and self._buckets[key].n > 0:
                out.append(self._summary(key))
        return out

    def mark_flushed(self, window_start: float) -> None:
        key = int(window_start)
        self._flushed.add(key)
        self._buckets.pop(key, None)
        if len(self._flushed) > self._keep_flushed:
            for old in sorted(self._flushed)[: len(self._flushed) - self._keep_flushed]:
                self._flushed.discard(old)

    def pending_bucket_count(self) -> int:
        return sum(1 for k in self._buckets if k not in self._flushed)
