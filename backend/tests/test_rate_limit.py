from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.rate_limit import _memory_limiter


def test_rate_limiter_blocks_after_threshold(client: TestClient, monkeypatch):
    settings = get_settings()
    _memory_limiter._hits.clear()
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_REQUESTS", 2)
    monkeypatch.setattr(settings, "RATE_LIMIT_WINDOW_SECONDS", 60)

    for _ in range(2):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username_or_email": "unknown", "password": "wrong"},
        )
        assert resp.status_code == 401

    limited = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "unknown", "password": "wrong"},
    )
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
