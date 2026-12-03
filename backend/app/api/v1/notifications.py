from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.database import get_db
from app.models.base import utc_now
from app.models.user import User
from app.repositories.incident_repo import NotificationRepository
from app.schemas.common import MessageResponse
from app.schemas.incident import NotificationOut

router = APIRouter(prefix="/notifications", tags=["Notifications"])
_notif_repo = NotificationRepository()


@router.get("", response_model=list[NotificationOut], summary="List recent security notifications")
def list_notifications(
    unread_only: bool = Query(default=False),
    limit: int = Query(default=30, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[NotificationOut]:
    items = _notif_repo.list_for_user(db, user_id=current_user.id, unread_only=unread_only, limit=limit)
    return [NotificationOut.model_validate(item) for item in items]


@router.patch("/{notification_id}/read", response_model=MessageResponse, summary="Mark notification as read")
def mark_notification_read(
    notification_id: int,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    _notif_repo.mark_read(db, notification_id=notification_id, read_at=utc_now())
    db.commit()
    return MessageResponse(message="Notification marked as read.")


@router.post("/read-all", response_model=MessageResponse, summary="Mark all notifications as read")
def mark_all_read(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    _notif_repo.mark_all_read(db, user_id=current_user.id, read_at=utc_now())
    db.commit()
    return MessageResponse(message="All notifications marked as read.")
