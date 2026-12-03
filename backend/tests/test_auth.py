def test_register_login_refresh_and_password_reset_flow(client):
    # 1. Register defaults to Viewer role
    reg_resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "analyst.viewer@netsec.io",
            "username": "viewer1",
            "full_name": "Viewer One",
            "password": "StrongPassword123!",
        },
    )
    assert reg_resp.status_code == 201, reg_resp.text
    reg_data = reg_resp.json()
    assert reg_data["user"]["role"]["name"] == "Viewer"
    assert "access_token" in reg_data
    assert "refresh_token" in reg_data

    # 2. Fetch /me
    me_resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {reg_data['access_token']}"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == "viewer1"

    # 3. Refresh token
    refresh_resp = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": reg_data["refresh_token"]},
    )
    assert refresh_resp.status_code == 200
    assert refresh_resp.json()["user"]["username"] == "viewer1"

    # Reject access token used as refresh token
    bad_refresh = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": reg_data["access_token"]},
    )
    assert bad_refresh.status_code == 401

    # 4. Forgot + reset password
    forgot_resp = client.post(
        "/api/v1/auth/forgot-password",
        json={"email": "analyst.viewer@netsec.io"},
    )
    assert forgot_resp.status_code == 200
    reset_token = forgot_resp.json()["reset_token_preview"]
    assert reset_token

    reset_resp = client.post(
        "/api/v1/auth/reset-password",
        json={"token": reset_token, "new_password": "UpdatedPassword456!"},
    )
    assert reset_resp.status_code == 200

    # 5. Old password rejected, new password succeeds
    old_login = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "viewer1", "password": "StrongPassword123!"},
    )
    assert old_login.status_code == 401

    new_login = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "viewer1", "password": "UpdatedPassword456!"},
    )
    assert new_login.status_code == 200

    # 6. Logout
    logout_resp = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {new_login.json()['access_token']}"},
    )
    assert logout_resp.status_code == 200


def test_duplicate_registration_rejected(client):
    payload = {
        "email": "dup@netsec.io",
        "username": "dupuser",
        "full_name": "Dup User",
        "password": "StrongPassword123!",
    }
    assert client.post("/api/v1/auth/register", json=payload).status_code == 201
    dup = client.post("/api/v1/auth/register", json=payload)
    assert dup.status_code == 409
