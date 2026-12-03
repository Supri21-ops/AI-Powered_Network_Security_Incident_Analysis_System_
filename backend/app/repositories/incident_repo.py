from typing import Optional, Tuple

from sqlalchemy import desc, func, or_, select, update
from sqlalchemy.orm import Session, joinedload

from app.models.incident import IncidentAnalysis, IncidentAssignment, SecurityIncident
from app.models.system import Notification
from app.repositories.base import apply_sorting, paginate_select


class IncidentRepository:
    SORT_FIELDS = {
        "id": SecurityIncident.id,
        "detected_at": SecurityIncident.detected_at,
        "severity": SecurityIncident.severity,
        "status": SecurityIncident.status,
        "confidence_score": SecurityIncident.confidence_score,
    }

    def get_by_id(self, db: Session, incident_id: int) -> Optional[SecurityIncident]:
        stmt = (
            select(SecurityIncident)
            .options(
                joinedload(SecurityIncident.assignments),
                joinedload(SecurityIncident.analysis),
                joinedload(SecurityIncident.threat_prediction),
            )
            .where(SecurityIncident.id == incident_id)
        )
        return db.execute(stmt).unique().scalar_one_or_none()

    def find_active_similar(
        self,
        db: Session,
        source_ip: str,
        destination_ip: Optional[str],
        attack_category: str,
    ) -> Optional[SecurityIncident]:
        stmt = (
            select(SecurityIncident)
            .where(
                SecurityIncident.source_ip == source_ip,
                SecurityIncident.destination_ip == destination_ip,
                SecurityIncident.attack_category == attack_category,
                SecurityIncident.status.in_(["Open", "Investigating"]),
            )
            .order_by(desc(SecurityIncident.id))
        )
        return db.execute(stmt).scalar_one_or_none()

    def count_all(self, db: Session) -> int:
        return int(db.execute(select(func.count(SecurityIncident.id))).scalar_one() or 0)

    def list_paginated(
        self,
        db: Session,
        page: int = 1,
        page_size: int = 20,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        attack_category: Optional[str] = None,
        search: Optional[str] = None,
        sort_by: str = "detected_at",
        sort_order: str = "desc",
    ) -> Tuple[list[SecurityIncident], int]:
        stmt = select(SecurityIncident)

        if status:
            stmt = stmt.where(SecurityIncident.status == status.strip())
        if severity:
            stmt = stmt.where(SecurityIncident.severity == severity.strip())
        if attack_category:
            stmt = stmt.where(SecurityIncident.attack_category == attack_category.strip())
        if search:
            pattern = f"%{search.strip()}%"
            stmt = stmt.where(
                or_(
                    SecurityIncident.incident_code.ilike(pattern),
                    SecurityIncident.title.ilike(pattern),
                    SecurityIncident.source_ip.ilike(pattern),
                    SecurityIncident.attack_category.ilike(pattern),
                )
            )

        stmt = apply_sorting(stmt, SecurityIncident, sort_by, sort_order, self.SORT_FIELDS, "detected_at")
        return paginate_select(db, stmt, page, page_size)

    def get_analysis_by_incident(self, db: Session, incident_id: int) -> Optional[IncidentAnalysis]:
        stmt = select(IncidentAnalysis).where(IncidentAnalysis.incident_id == incident_id)
        return db.execute(stmt).scalar_one_or_none()


class NotificationRepository:
    def list_for_user(
        self,
        db: Session,
        user_id: int,
        unread_only: bool = False,
        limit: int = 30,
    ) -> list[Notification]:
        stmt = (
            select(Notification)
            .where(or_(Notification.user_id == user_id, Notification.user_id.is_(None)))
            .order_by(Notification.created_at.desc())
            .limit(limit)
        )
        if unread_only:
            stmt = stmt.where(Notification.is_read.is_(False))
        return list(db.execute(stmt).scalars().all())

    def mark_read(self, db: Session, notification_id: int, read_at: object) -> None:
        db.execute(
            update(Notification)
            .where(Notification.id == notification_id)
            .values(is_read=True, read_at=read_at)
        )

    def mark_all_read(self, db: Session, user_id: int, read_at: object) -> None:
        db.execute(
            update(Notification)
            .where(
                or_(Notification.user_id == user_id, Notification.user_id.is_(None)),
                Notification.is_read.is_(False),
            )
            .values(is_read=True, read_at=read_at)
        )
