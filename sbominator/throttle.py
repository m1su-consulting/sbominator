"""Rate limits shared by every API and web process, kept in PostgreSQL (NFR-5, K-6).

Counters live in the UNLOGGED table ``rate_limits``: one row per key and time window. A limit is a sliding window,
estimated from the current and the previous fixed window (the previous one weighted by how much of it still
overlaps), so two processes, or two instances behind a load balancer, share the same count. The counters are not
worth keeping through a database crash, which is why the table is unlogged; the worker removes expired rows.
"""

import time

from sqlalchemy import text

from sbominator.db import get_engine

_HIT = text("""
WITH up AS (
    INSERT INTO rate_limits (key, bucket, hits, expires_at)
    VALUES (:key, :bucket, 1, now() + make_interval(secs => :keep))
    ON CONFLICT (key, bucket) DO UPDATE SET hits = rate_limits.hits + 1
    RETURNING hits
)
SELECT (SELECT hits FROM up),
       coalesce((SELECT hits FROM rate_limits WHERE key = :key AND bucket = :bucket - 1), 0)
""")
_READ = text("""
SELECT coalesce(sum(hits) FILTER (WHERE bucket = :bucket), 0), coalesce(sum(hits) FILTER (WHERE bucket = :bucket - 1), 0)
FROM rate_limits WHERE key = :key AND bucket IN (:bucket, :bucket - 1)
""")
_RESET = text("DELETE FROM rate_limits WHERE key = :key")
_PRUNE = text("DELETE FROM rate_limits WHERE expires_at < now()")


class SharedLimit:
    """Counts events per key over a sliding window of `window` seconds, for every process at once."""

    def __init__(self, name: str, window_seconds: int):
        self.name = name
        self.window = max(int(window_seconds), 1)

    def _params(self, key: str) -> tuple[dict, float]:
        now = time.time()
        bucket = int(now // self.window)
        overlap = 1 - (now - bucket * self.window) / self.window  # share of the previous window still inside
        return {"key": f"{self.name}:{key}"[:300], "bucket": bucket, "keep": 2 * self.window}, overlap

    def hit(self, key: str) -> float:
        """Count one event and return the events in the last window, this one included."""
        params, overlap = self._params(key)
        with get_engine().begin() as conn:
            cur, prev = conn.execute(_HIT, params).one()
        return cur + prev * overlap

    def count(self, key: str) -> float:
        params, overlap = self._params(key)
        with get_engine().connect() as conn:
            cur, prev = conn.execute(_READ, params).one()
        return cur + prev * overlap

    def reset(self, key: str) -> None:
        params, _ = self._params(key)
        with get_engine().begin() as conn:
            conn.execute(_RESET, {"key": params["key"]})


class RateLimit:
    """At most `limit` calls per `window` seconds per key, across every process."""

    def __init__(self, name: str, limit: int, window_seconds: int = 60):
        self.limit = limit
        self._counter = SharedLimit(name, window_seconds)

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        return self._counter.hit(key) <= self.limit


class LoginThrottle:
    """Blocks sign-in for a user name or an address after `max_failures` failures within the window."""

    def __init__(self, max_failures: int, window_seconds: int):
        self.max_failures = max_failures
        self._counter = SharedLimit("login", window_seconds)

    def blocked(self, *keys: str) -> bool:
        return self.max_failures > 0 and any(self._counter.count(k) >= self.max_failures for k in keys)

    def fail(self, *keys: str) -> None:
        for k in keys:
            self._counter.hit(k)

    def reset(self, *keys: str) -> None:
        for k in keys:
            self._counter.reset(k)


def prune() -> int:
    """Remove expired counters (worker, hourly)."""
    with get_engine().begin() as conn:
        return conn.execute(_PRUNE).rowcount or 0
