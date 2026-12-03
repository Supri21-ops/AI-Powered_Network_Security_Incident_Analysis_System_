from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.database import get_db
from app.models.user import User
from app.repositories.audit_repo import AuditLogRepository
from app.schemas.audit import AuditLogOut
from app.schemas.common import PaginatedResponse, SortOrder

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])
_audit_repo = AuditLogRepository()


@router.get(
    "",
    response_model=PaginatedResponse[AuditLogOut],
    summary="List security and administrative audit logs (Admin only)",
)
def list_audit_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    action: Optional[str] = Query(default=None),
    resource_type: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    actor_username: Optional[str] = Query(default=None),
    sort_by: str = Query(default="created_at"),
    sort_order: SortOrder = Query(default="desc"),
    _: User = Depends(require_roles("Admin")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[AuditLogOut]:
    logs, total = _audit_repo.list_paginated(
        db=db,
        page=page,
        page_size=page_size,
        action=action,
        resource_type=resource_type,
        status=status,
        actor_username=actor_username,
        sort_by=sort_by,
        sort_order=sort_order,
    )
    return PaginatedResponse.build(
        items=[AuditLogOut.model_validate(item) for item in logs],
        page=page,
        page_size=page_size,
        total_items=total,
    )
