import asyncio
from contextlib import asynccontextmanager

import socketio
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import inspect

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.database import SessionLocal, engine
from app.core.exceptions import register_exception_handlers
from app.core.logging import get_logger, setup_logging
from app.services.realtime_service import realtime_hub
from app.services.seed_service import seed_initial_data

settings = get_settings()
setup_logging(debug=settings.DEBUG)
logger = get_logger("app.main")


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Startup and shutdown hooks for seeding default roles/admin and binding realtime event loop."""
    realtime_hub.bind_loop(asyncio.get_running_loop())
    try:
        if inspect(engine).has_table("roles"):
            with SessionLocal() as db:
                seed_initial_data(db)
        else:
            logger.warning("Database tables not found; run 'alembic upgrade head' before serving traffic.")
    except Exception as exc:
        logger.warning("Skipping startup seed due to database error: %s", exc)
    yield


def create_application() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description=(
            "Enterprise cybersecurity platform for network traffic monitoring, "
            "ML-based threat detection, incident lifecycle management, and AI incident analysis."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    register_exception_handlers(app)
    app.include_router(api_router, prefix=settings.API_V1_PREFIX)
    app.mount("/socket.io", socketio.ASGIApp(realtime_hub.sio, socketio_path=""))
    return app


app = create_application()
