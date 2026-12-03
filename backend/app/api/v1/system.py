from fastapi import APIRouter, Depends

from app.api.deps import require_roles
from app.core.config import get_settings
from app.core.redis_client import check_redis_health
from app.models.user import User

router = APIRouter(prefix="/system", tags=["System Administration"])


@router.get("/config", summary="Retrieve sanitized runtime system configuration (Admin only)")
def get_system_config(_: User = Depends(require_roles("Admin"))) -> dict[str, object]:
    settings = get_settings()
    db_backend = "postgresql" if "postgresql" in settings.DATABASE_URL else "sqlite"
    llm_mode = "live_llm" if bool(settings.LLM_API_KEY) else "evidence_grounded_fallback"
    return {
        "app_name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
        "database_backend": db_backend,
        "redis_status": check_redis_health(),
        "rate_limit_enabled": settings.RATE_LIMIT_ENABLED,
        "rate_limit_requests": settings.RATE_LIMIT_REQUESTS,
        "rate_limit_window_seconds": settings.RATE_LIMIT_WINDOW_SECONDS,
        "llm_mode": llm_mode,
        "llm_model": settings.LLM_MODEL,
        "ml_model_dir": settings.ML_MODEL_DIR,
    }
