from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.redis_client import check_redis_health

router = APIRouter(tags=["System Health"])


@router.get("/health", summary="Check API, database, and Redis readiness")
def health_check(db: Session = Depends(get_db)) -> dict[str, object]:
    settings = get_settings()
    db_status = "up"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "down"

    redis_status = check_redis_health()
    overall = "healthy" if db_status == "up" else "degraded"

    return {
        "status": overall,
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dependencies": {
            "database": db_status,
            "redis": redis_status,
        },
    }
