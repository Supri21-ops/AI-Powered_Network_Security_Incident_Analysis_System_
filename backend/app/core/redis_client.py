from typing import Optional

import redis

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger("app.redis")

_redis_client: Optional[redis.Redis] = None


def get_redis_client() -> Optional[redis.Redis]:
    """Return a lazily initialized Redis client, or None if unavailable."""
    global _redis_client
    if _redis_client is not None:
        return _redis_client

    settings = get_settings()
    try:
        client = redis.Redis.from_url(
            settings.REDIS_URL,
            decode_responses=True,
            socket_connect_timeout=1.0,
            socket_timeout=1.0,
        )
        client.ping()
        _redis_client = client
        return _redis_client
    except Exception as exc:
        logger.debug("Redis unavailable (%s); continuing with local fallback", exc)
        return None


def check_redis_health() -> str:
    """Return 'up' if Redis responds to PING, otherwise 'unavailable'."""
    settings = get_settings()
    try:
        client = redis.Redis.from_url(
            settings.REDIS_URL,
            decode_responses=True,
            socket_connect_timeout=0.5,
            socket_timeout=0.5,
        )
        return "up" if client.ping() else "unavailable"
    except Exception:
        return "unavailable"
