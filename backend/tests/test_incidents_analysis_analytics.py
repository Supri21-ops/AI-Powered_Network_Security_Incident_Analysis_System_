from app.core.config import get_settings
from tests.conftest import login_and_get_headers


def test_incident_correlation_lifecycle_ai_analysis_and_exports(client):
    settings = get_settings()
    admin_headers = login_and_get_headers(
        client,
        settings.INITIAL_ADMIN_USERNAME,
        settings.INITIAL_ADMIN_PASSWORD,
    )

    # Create a Security Analyst user for assignment
    analyst_resp = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "email": "ir.analyst@netsec.io",
            "username": "ir_analyst",
            "full_name": "Incident Responder",
            "password": "ResponderPassword123!",
            "role_name": "Security Analyst",
        },
    )
    assert analyst_resp.status_code == 201
    analyst_id = analyst_resp.json()["id"]
    analyst_headers = login_and_get_headers(client, "ir_analyst", "ResponderPassword123!")

    # 1. Ingest a DDoS event -> auto-creates a Critical SecurityIncident + Notification
    ingest_resp = client.post(
        "/api/v1/traffic/ingest",
        headers=admin_headers,
        json={
            "source_ip": "203.0.113.88",
            "destination_ip": "10.0.20.10",
            "source_port": 41234,
            "destination_port": 80,
            "protocol": "UDP",
            "packet_count": 6500,
            "byte_count": 6200000,
            "duration_ms": 40.0,
            "tcp_flags": "",
            "ingestion_source": "api",
        },
    )
    assert ingest_resp.status_code == 201

    inc_list = client.get("/api/v1/incidents", headers=analyst_headers)
    assert inc_list.status_code == 200
    assert inc_list.json()["meta"]["total_items"] >= 1
    incident_id = inc_list.json()["items"][0]["id"]

    # 2. Notifications were generated for the high/critical incident
    notif_resp = client.get("/api/v1/notifications", headers=analyst_headers)
    assert notif_resp.status_code == 200
    assert len(notif_resp.json()) >= 1

    # 3. Assign analyst & add investigation note
    assign_resp = client.post(
        f"/api/v1/incidents/{incident_id}/assign",
        headers=admin_headers,
        json={"analyst_id": analyst_id, "notes": "Primary triage owner"},
    )
    assert assign_resp.status_code == 200
    assert len(assign_resp.json()["assignments"]) == 1

    note_resp = client.post(
        f"/api/v1/incidents/{incident_id}/notes",
        headers=analyst_headers,
        json={"note": "Confirmed UDP flood spike at edge gateway."},
    )
    assert note_resp.status_code == 200

    # 4. Lifecycle transitions: Open -> Investigating -> Contained -> Resolved
    for next_status in ("Investigating", "Contained", "Resolved"):
        st_resp = client.patch(
            f"/api/v1/incidents/{incident_id}/status",
            headers=analyst_headers,
            json={"status": next_status},
        )
        assert st_resp.status_code == 200
        assert st_resp.json()["status"] == next_status
    assert st_resp.json()["resolved_at"] is not None

    # 5. AI Incident Analysis (7 structured sections + checklist + verified_facts vs model_inferences)
    analysis_resp = client.post(f"/api/v1/incidents/{incident_id}/analysis", headers=analyst_headers)
    assert analysis_resp.status_code == 200
    analysis = analysis_resp.json()
    assert analysis["verified_facts"]["source_ip"] == "203.0.113.88"
    assert analysis["model_inferences"]["predicted_attack_category"] == "DDoS"
    assert len(analysis["recommended_response"]) >= 1
    assert len(analysis["prevention_strategies"]) >= 1
    assert len(analysis["investigation_checklist"]) >= 1

    toggle_resp = client.patch(
        f"/api/v1/incidents/{incident_id}/analysis/checklist",
        headers=analyst_headers,
        json={"step_index": 0, "completed": True},
    )
    assert toggle_resp.status_code == 200
    assert toggle_resp.json()["investigation_checklist"][0]["completed"] is True

    # 6. Dashboard, analytics, CSV & PDF exports, and system config
    dash_resp = client.get("/api/v1/analytics/dashboard", headers=analyst_headers)
    assert dash_resp.status_code == 200
    assert dash_resp.json()["total_incidents"] >= 1

    overview_resp = client.get("/api/v1/analytics/overview", headers=analyst_headers)
    assert overview_resp.status_code == 200
    assert overview_resp.json()["resolution_stats"]["resolved_incidents"] >= 1

    csv_resp = client.get("/api/v1/analytics/export/csv", headers=analyst_headers)
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "203.0.113.88" in csv_resp.text

    pdf_resp = client.get("/api/v1/analytics/export/pdf", headers=analyst_headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF")

    inc_pdf_resp = client.get(f"/api/v1/incidents/{incident_id}/report/pdf", headers=analyst_headers)
    assert inc_pdf_resp.status_code == 200
    assert inc_pdf_resp.content.startswith(b"%PDF")

    sys_resp = client.get("/api/v1/system/config", headers=admin_headers)
    assert sys_resp.status_code == 200
    assert "llm_mode" in sys_resp.json()
