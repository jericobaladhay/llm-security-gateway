"""Per-client sliding-window rate limiting."""

import math
import os
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock

from fastapi import Depends, HTTPException, Response

from llm_security_gateway import audit
from llm_security_gateway.auth import require_api_key


@dataclass
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int


class RateLimiter:
    """Allow each client at most `limit` requests in any `window_seconds` period.

    State lives in memory, so it works for a single gateway instance. Running
    several instances would need a shared store such as Redis.
    """

    def __init__(
        self,
        limit: int,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limit = limit
        self.window = window_seconds
        self.clock = clock
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, client: str) -> RateLimitResult:
        now = self.clock()
        with self._lock:
            hits = self._hits[client]
            # Drop requests that have slid out of the window
            while hits and hits[0] <= now - self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                retry_after = math.ceil(hits[0] + self.window - now)
                return RateLimitResult(False, self.limit, 0, max(retry_after, 1))
            hits.append(now)
            return RateLimitResult(True, self.limit, self.limit - len(hits), 0)


limiter = RateLimiter(limit=int(os.getenv("RATE_LIMIT_PER_MINUTE", "60")))


def enforce_rate_limit(
    response: Response, client: str = Depends(require_api_key)
) -> str:
    """Authenticate the client, then reject it with 429 if it is over its limit."""
    result = limiter.check(client)
    headers = {
        "X-RateLimit-Limit": str(result.limit),
        "X-RateLimit-Remaining": str(result.remaining),
    }
    if not result.allowed:
        audit.log_event(client, "n/a", "rate_limited", 0.0, 0, 429, 0.0)
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded",
            headers={**headers, "Retry-After": str(result.retry_after)},
        )
    response.headers.update(headers)
    return client
