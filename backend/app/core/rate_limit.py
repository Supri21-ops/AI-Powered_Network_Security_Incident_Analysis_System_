import time
from collections import defaultdict
from threading import Lock
from typing import Dict, List

from fastapi import Request

from app.core.config import get_settings
from app.core.exceptions import RateLimitExceededError
from app.core.redis_client import get_redis_client


class InMemoryRateLimiter:
    """Thread-safe sliding-window rate limiter used when Redis is offline."""

    def __init__(self) -> None:
        self._hits: Dict[str, List[float]] = defaultdict(list)
        self._lock = Lock()

    def check(self, key: str, limit: int, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            timestamps = [ts for ts in self._hits[key] if ts > cutoff]
            if len(timestamps) >= limit:
                retry_after = max(1, int(window_seconds - (now - timestamps[0])))
                self._hits[key] = timestamps
                raise RateLimitExceededError(retry_after=retry_after)
            timestamps.append(now)
            self._hits[key] = timestamps


_memory_limiter = InMemoryRateLimiter()


def enforce_rate_limit(request: Request, scope: str = "global") -> None:
    """Enforce per-IP rate limiting via Redis, falling back to in-memory tracking."""
    settings = get_settings()
    if not settings.RATE_LIMIT_ENABLED:
        return

    client_ip = request.client.host if request.client else "unknown"
    key = f"ratelimit:{scope}:{client_ip}"
    limit = settings.RATE_LIMIT_REQUESTS
    window = settings.RATE_LIMIT_WINDOW_SECONDS

    redis_client = get_redis_client()
    if redis_client is not None:
        try:
            current = redis_client.incr(key)
            if current == 1:
                redis_client.expire(key, window)
            if current > limit:
                ttl = redis_client.ttl(key)
                raise RateLimitExceededError(retry_after=ttl if ttl > 0 else window)
            return
        except RateLimitExceededError:
            raise
        except Exception:
            # Fall back transparently if Redis drops mid-request
            pass

    _memory_limiter.check(key=key, limit=limit, window_seconds=window)
