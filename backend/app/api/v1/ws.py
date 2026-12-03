from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.services.realtime_service import realtime_hub

router = APIRouter(tags=["Real-Time Streaming"])


@router.websocket("/ws/stream")
async def websocket_stream(websocket: WebSocket) -> None:
    """Native WebSocket stream emitting real-time traffic, threat, and incident updates."""
    await realtime_hub.register_ws(websocket)
    try:
        await websocket.send_json({"event": "connected", "data": {"status": "streaming"}})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        realtime_hub.unregister_ws(websocket)
