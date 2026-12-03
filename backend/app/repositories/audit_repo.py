from typing import Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.system import AuditLog
from app.repositories.base import apply_sorting, paginate_select


class AuditLogRepository:
    SORT_FIELDS = {
        "id": AuditLog.id,
        "action": AuditLog.action,
        "resource_type": AuditLog.resource_type,
        "status": AuditLog.status,
        "created_at": AuditLog.created_at,
    }

    def create(self, db: Session, entry: AuditLog) -> AuditLog:
        db.add(entry)
        db.flush()
        return entry

    def list_paginated(
        self,
        db: Session,
        page: int = 1,
        page_size: int = 25,
        action: Optional[str] = None,
        resource_type: Optional[str] = None,
        status: Optional[str] = None,
        actor_username: Optional[str] = None,
        sort_by: str = "created_at",
        sort_order: str = "desc",
    ) -> Tuple[list[AuditLog], int]:
        stmt = select(AuditLog)

        if action:
            stmt = stmt.where(AuditLog.action.ilike(f"%{action.strip()}%"))
        if resource_type:
            stmt = stmt.where(AuditLog.resource_type == resource_type.strip())
        if status:
            stmt = stmt.where(AuditLog.status == status.strip())
        if actor_username:
            stmt = stmt.where(AuditLog.actor_username.ilike(f"%{actor_username.strip()}%"))

        stmt = apply_sorting(stmt, AuditLog, sort_by, sort_order, self.SORT_FIELDS, "created_at")
        return paginate_select(db, stmt, page, page_size)
