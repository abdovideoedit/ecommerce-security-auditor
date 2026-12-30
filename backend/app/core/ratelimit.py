"""Small in-process limiter for credential endpoints.

Per-instance only: on a multi-instance deployment put this in Redis. Documented in
docs/SECURITY_POLICY.md rather than pretending it is cluster-wide.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from threading import Lock

from app.core.errors import AppError


class TooManyRequests(AppError):
    status_code = 429
    code = "too_many_requests"

    def __init__(self, retry_after: int):
        super().__init__(self.code, "Too many attempts", {"retry_after_seconds": retry_after})


class SlidingWindowLimiter:
    def __init__(self, *, limit: int, window_seconds: int) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def hit(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            bucket = self._hits[key]
            while bucket and now - bucket[0] > self.window:
                bucket.popleft()
            if len(bucket) >= self.limit:
                raise TooManyRequests(int(self.window - (now - bucket[0])) + 1)
            bucket.append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)
