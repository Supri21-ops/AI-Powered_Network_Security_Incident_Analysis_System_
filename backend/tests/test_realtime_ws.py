def test_websocket_stream_connection(client):
    with client.websocket_connect("/api/v1/ws/stream") as ws:
        payload = ws.receive_json()
        assert payload["event"] == "connected"
        assert payload["data"]["status"] == "streaming"
