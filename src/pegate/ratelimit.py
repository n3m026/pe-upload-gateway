"""Per-client token bucket.

shortcut: state lives in this process only; behind several replicas, move it to Redis.
"""

from __future__ import annotations

import threading
import time


class TokenBucket:
    MAX_KEYS = 10_000

    def __init__(self, per_minute: int, burst: int | None = None, clock=time.monotonic):
        self.rate = per_minute / 60.0
        self.capacity = float(burst or per_minute)
        self.clock = clock
        self._buckets: dict[str, tuple[float, float]] = {}  # key -> (tokens, last_ts)
        self._lock = threading.Lock()

    def acquire(self, key: str) -> float:
        """Take one token. Returns 0 if allowed, else seconds until the next token."""
        now = self.clock()
        with self._lock:
            if len(self._buckets) > self.MAX_KEYS:  # bound memory under many-client floods
                full_after = self.capacity / self.rate
                self._buckets = {k: v for k, v in self._buckets.items() if now - v[1] < full_after}
            tokens, last = self._buckets.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            if tokens >= 1:
                self._buckets[key] = (tokens - 1, now)
                return 0.0
            self._buckets[key] = (tokens, now)
            return (1 - tokens) / self.rate
