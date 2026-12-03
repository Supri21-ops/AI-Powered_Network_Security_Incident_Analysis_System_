from app.core.config import get_settings
from tests.conftest import login_and_get_headers


def test_admin_user_management_and_rbac_enforcement(client):
    settings = get_settings()
    admin_headers = login_and_get_headers(
        client,
        settings.INITIAL_ADMIN_USERNAME,
        settings.INITIAL_ADMIN_PASSWORD,
    )

    # Admin can list roles
    roles_resp = client.get("/api/v1/users/roles", headers=admin_headers)
    assert roles_resp.status_code == 200
    role_names = {r["name"] for r in roles_resp.json()}
    assert role_names == {"Admin", "Security Analyst", "Viewer"}

    # Admin creates a Security Analyst user
    create_resp = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "email": "soc.analyst@netsec.io",
            "username": "soc_analyst",
            "full_name": "SOC Analyst",
            "password": "AnalystPassword123!",
            "role_name": "Security Analyst",
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    analyst_id = create_resp.json()["id"]
    assert create_resp.json()["role"]["name"] == "Security Analyst"

    # Analyst cannot access Admin-only endpoints
    analyst_headers = login_and_get_headers(client, "soc_analyst", "AnalystPassword123!")
    forbidden_list = client.get("/api/v1/users", headers=analyst_headers)
    assert forbidden_list.status_code == 403

    # Analyst can view own profile, but not Admin profile
    own_profile = client.get(f"/api/v1/users/{analyst_id}", headers=analyst_headers)
    assert own_profile.status_code == 200
    other_profile = client.get("/api/v1/users/1", headers=analyst_headers)
    assert other_profile.status_code == 403

    # Admin filters and paginates users
    list_resp = client.get(
        "/api/v1/users?role_name=Security%20Analyst&page=1&page_size=10",
        headers=admin_headers,
    )
    assert list_resp.status_code == 200
    assert list_resp.json()["meta"]["total_items"] == 1

    # Admin deactivates analyst; deactivated user cannot log in
    patch_resp = client.patch(
        f"/api/v1/users/{analyst_id}",
        headers=admin_headers,
        json={"is_active": False},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["is_active"] is False

    deactivated_login = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "soc_analyst", "password": "AnalystPassword123!"},
    )
    assert deactivated_login.status_code == 401
