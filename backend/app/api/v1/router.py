from fastapi import APIRouter

from app.api.v1 import (
    analytics,
    audit,
    auth,
    health,
    incidents,
    notifications,
    system,
    threats,
    traffic,
    users,
    ws,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(audit.router)
api_router.include_router(traffic.router)
api_router.include_router(threats.router)
api_router.include_router(incidents.router)
api_router.include_router(notifications.router)
api_router.include_router(analytics.router)
api_router.include_router(system.router)
api_router.include_router(ws.router)
