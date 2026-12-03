def test_health_endpoint(client):
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "healthy"
    assert body["dependencies"]["database"] == "up"


def test_openapi_docs_available(client):
    resp = client.get("/openapi.json")
    assert resp.status_code == 200
    schema = resp.json()
    assert "/api/v1/auth/login" in schema["paths"]
    assert "/api/v1/users" in schema["paths"]
    assert "/api/v1/audit-logs" in schema["paths"]
