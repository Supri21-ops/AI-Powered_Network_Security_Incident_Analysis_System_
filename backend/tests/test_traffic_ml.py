from app.core.config import get_settings
from tests.conftest import login_and_get_headers


def test_traffic_ingest_batch_simulate_and_threat_endpoints(client):
    settings = get_settings()
    admin_headers = login_and_get_headers(
        client,
        settings.INITIAL_ADMIN_USERNAME,
        settings.INITIAL_ADMIN_PASSWORD,
    )

    # 1. Viewer cannot ingest traffic
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "trafficviewer@netsec.io",
            "username": "trafficviewer",
            "full_name": "Traffic Viewer",
            "password": "StrongPassword123!",
        },
    )
    viewer_headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    forbidden_ingest = client.post(
        "/api/v1/traffic/ingest",
        headers=viewer_headers,
        json={
            "source_ip": "192.0.2.55",
            "destination_ip": "10.0.20.10",
            "source_port": 51000,
            "destination_port": 22,
            "protocol": "TCP",
            "packet_count": 2,
            "byte_count": 120,
            "duration_ms": 2.0,
            "tcp_flags": "SYN",
        },
    )
    assert forbidden_ingest.status_code == 403

    # 2. Admin ingests single suspicious Port Scan event
    ingest_resp = client.post(
        "/api/v1/traffic/ingest",
        headers=admin_headers,
        json={
            "source_ip": "192.0.2.77",
            "destination_ip": "10.0.20.15",
            "source_port": 54321,
            "destination_port": 8089,
            "protocol": "TCP",
            "packet_count": 2,
            "byte_count": 108,
            "duration_ms": 1.8,
            "tcp_flags": "SYN,RST",
            "ingestion_source": "api",
        },
    )
    assert ingest_resp.status_code == 201, ingest_resp.text
    event_data = ingest_resp.json()
    assert event_data["prediction"]["attack_category"] == "Port Scanning"
    assert event_data["prediction"]["is_malicious"] is True

    # 3. Batch ingestion runs background ML classification
    batch_resp = client.post(
        "/api/v1/traffic/ingest/batch",
        headers=admin_headers,
        json={
            "events": [
                {
                    "source_ip": "10.0.1.12",
                    "destination_ip": "10.0.20.10",
                    "source_port": 49152,
                    "destination_port": 443,
                    "protocol": "HTTPS",
                    "packet_count": 20,
                    "byte_count": 12400,
                    "duration_ms": 500.0,
                    "tcp_flags": "ACK,PSH",
                },
                {
                    "source_ip": "203.0.113.99",
                    "destination_ip": "10.0.20.10",
                    "source_port": 12345,
                    "destination_port": 80,
                    "protocol": "UDP",
                    "packet_count": 5000,
                    "byte_count": 4800000,
                    "duration_ms": 40.0,
                    "tcp_flags": "",
                },
            ]
        },
    )
    assert batch_resp.status_code == 202
    assert batch_resp.json()["accepted_count"] == 2

    # Verify background task populated predictions
    events_resp = client.get("/api/v1/traffic/events?page=1&page_size=20", headers=viewer_headers)
    assert events_resp.status_code == 200
    assert events_resp.json()["meta"]["total_items"] == 3
    assert all(ev["prediction"] is not None for ev in events_resp.json()["items"])

    # 4. Simulate traffic burst
    sim_resp = client.post(
        "/api/v1/traffic/simulate",
        headers=admin_headers,
        json={"count": 10, "malicious_ratio": 0.5},
    )
    assert sim_resp.status_code == 201
    assert len(sim_resp.json()) == 10

    # 5. Threat predictions, summary, and models endpoints
    preds_resp = client.get("/api/v1/threats/predictions?is_malicious=true", headers=viewer_headers)
    assert preds_resp.status_code == 200
    assert preds_resp.json()["meta"]["total_items"] >= 2

    summary_resp = client.get("/api/v1/threats/summary", headers=viewer_headers)
    assert summary_resp.status_code == 200
    assert summary_resp.json()["total_events"] == 13

    models_resp = client.get("/api/v1/threats/models", headers=viewer_headers)
    assert models_resp.status_code == 200
    model_types = {m["model_type"] for m in models_resp.json()}
    assert model_types == {"random_forest", "isolation_forest"}
