import asyncio
from typing import Any, Dict, Optional, Set

import socketio
from fastapi import WebSocket

from app.core.logging import get_logger
from app.core.security import decode_token

logger = get_logger("app.realtime")


class RealtimeHub:
    """Coordinates Socket.IO and raw WebSocket broadcasts from sync or async backend paths."""

    def __init__(self) -> None:
        self.sio = socketio.AsyncServer(
            async_mode="asgi",
            cors_allowed_origins="*",
            logger=False,
            engineio_logger=False,
        )
        self._ws_clients: Set[WebSocket] = set()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._register_handlers()

    def _register_handlers(self) -> None:
        @self.sio.event
        async def connect(sid: str, environ: Dict[str, Any], auth: Optional[Dict[str, Any]] = None) -> bool:
            token = (auth or {}).get("token")
            if token:
                try:
                    decode_token(str(token), expected_type="access")
                except Exception:
                    logger.warning("Rejected Socket.IO connection with invalid token: %s", sid)
                    return False
            logger.info("Socket.IO client connected: %s", sid)
            return True

        @self.sio.event
        async def disconnect(sid: str) -> None:
            logger.info("Socket.IO client disconnected: %s", sid)

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def register_ws(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._ws_clients.add(websocket)

    def unregister_ws(self, websocket: WebSocket) -> None:
        self._ws_clients.discard(websocket)

    async def broadcast(self, event_name: str, payload: Dict[str, Any]) -> None:
        await self.sio.emit(event_name, payload)
        stale: list[WebSocket] = []
        message = {"event": event_name, "data": payload}
        for ws in list(self._ws_clients):
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self._ws_clients.discard(ws)

    def emit_sync(self, event_name: str, payload: Dict[str, Any]) -> None:
        """Schedule a broadcast safely from synchronous route handlers or background tasks."""
        loop = self._loop
        if loop is None or loop.is_closed():
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                return
        if loop.is_running():
            asyncio.run_coroutine_threadsafe(self.broadcast(event_name, payload), loop)


realtime_hub = RealtimeHub()
