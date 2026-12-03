from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models.system import AuditLog
from app.models.user import User
from app.repositories.audit_repo import AuditLogRepository


class AuditService:
    def __init__(self) -> None:
        self._repo = AuditLogRepository()

    def record(
        self,
        db: Session,
        action: str,
        resource_type: str,
        resource_id: Optional[str] = None,
        actor: Optional[User] = None,
        actor_username: Optional[str] = None,
        status: str = "success",
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditLog:
        entry = AuditLog(
            user_id=actor.id if actor else None,
            actor_username=actor.username if actor else actor_username,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            status=status,
            ip_address=ip_address,
            user_agent=user_agent[:255] if user_agent else None,
            details=details or {},
        )
        return self._repo.create(db, entry)


audit_service = AuditService()
