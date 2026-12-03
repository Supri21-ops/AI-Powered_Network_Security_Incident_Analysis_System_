from app.core.config import get_settings
from tests.conftest import login_and_get_headers


def test_audit_logs_recorded_and_restricted_to_admin(client):
    settings = get_settings()
    admin_headers = login_and_get_headers(
        client,
        settings.INITIAL_ADMIN_USERNAME,
        settings.INITIAL_ADMIN_PASSWORD,
    )

    # Trigger an auth failure + registration
    client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "nonexistent", "password": "wrong"},
    )
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "audittest@netsec.io",
            "username": "audittest",
            "full_name": "Audit Test",
            "password": "StrongPassword123!",
        },
    )
    viewer_headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    # Viewer cannot read audit logs
    assert client.get("/api/v1/audit-logs", headers=viewer_headers).status_code == 403

    # Admin can read and filter audit logs
    logs_resp = client.get(
        "/api/v1/audit-logs?action=auth.login&status=failure",
        headers=admin_headers,
    )
    assert logs_resp.status_code == 200
    items = logs_resp.json()["items"]
    assert len(items) >= 1
    assert items[0]["action"] == "auth.login"
    assert items[0]["status"] == "failure"
