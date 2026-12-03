from typing import Optional, Tuple

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.models.network import ModelVersion, NetworkEvent, ThreatPrediction
from app.repositories.base import apply_sorting, paginate_select


class ModelVersionRepository:
    def get_by_name_version(self, db: Session, name: str, version: str) -> Optional[ModelVersion]:
        stmt = select(ModelVersion).where(
            ModelVersion.name == name,
            ModelVersion.version == version,
        )
        return db.execute(stmt).scalar_one_or_none()

    def get_active_by_type(self, db: Session, model_type: str) -> Optional[ModelVersion]:
        stmt = (
            select(ModelVersion)
            .where(ModelVersion.model_type == model_type, ModelVersion.is_active.is_(True))
            .order_by(ModelVersion.id.desc())
        )
        return db.execute(stmt).scalar_one_or_none()

    def list_all(self, db: Session) -> list[ModelVersion]:
        stmt = select(ModelVersion).order_by(ModelVersion.is_active.desc(), ModelVersion.trained_at.desc())
        return list(db.execute(stmt).scalars().all())


class NetworkEventRepository:
    SORT_FIELDS = {
        "id": NetworkEvent.id,
        "timestamp": NetworkEvent.timestamp,
        "source_ip": NetworkEvent.source_ip,
        "destination_port": NetworkEvent.destination_port,
        "packet_count": NetworkEvent.packet_count,
        "byte_count": NetworkEvent.byte_count,
    }

    def get_by_id(self, db: Session, event_id: int) -> Optional[NetworkEvent]:
        stmt = (
            select(NetworkEvent)
            .options(joinedload(NetworkEvent.prediction))
            .where(NetworkEvent.id == event_id)
        )
        return db.execute(stmt).scalar_one_or_none()

    def list_by_ids(self, db: Session, event_ids: list[int]) -> list[NetworkEvent]:
        if not event_ids:
            return []
        stmt = select(NetworkEvent).where(NetworkEvent.id.in_(event_ids))
        return list(db.execute(stmt).scalars().all())

    def list_paginated(
        self,
        db: Session,
        page: int = 1,
        page_size: int = 25,
        search: Optional[str] = None,
        protocol: Optional[str] = None,
        is_malicious: Optional[bool] = None,
        attack_category: Optional[str] = None,
        ingestion_source: Optional[str] = None,
        sort_by: str = "timestamp",
        sort_order: str = "desc",
    ) -> Tuple[list[NetworkEvent], int]:
        stmt = select(NetworkEvent).options(joinedload(NetworkEvent.prediction))

        if search:
            pattern = f"%{search.strip()}%"
            stmt = stmt.where(
                or_(
                    NetworkEvent.source_ip.ilike(pattern),
                    NetworkEvent.destination_ip.ilike(pattern),
                    NetworkEvent.protocol.ilike(pattern),
                )
            )
        if protocol:
            stmt = stmt.where(NetworkEvent.protocol == protocol.strip().upper())
        if ingestion_source:
            stmt = stmt.where(NetworkEvent.ingestion_source == ingestion_source.strip())
        if is_malicious is not None or attack_category:
            stmt = stmt.join(NetworkEvent.prediction)
            if is_malicious is not None:
                stmt = stmt.where(ThreatPrediction.is_malicious == is_malicious)
            if attack_category:
                stmt = stmt.where(ThreatPrediction.attack_category == attack_category.strip())

        stmt = apply_sorting(stmt, NetworkEvent, sort_by, sort_order, self.SORT_FIELDS, "timestamp")
        return paginate_select(db, stmt, page, page_size)


class ThreatPredictionRepository:
    SORT_FIELDS = {
        "id": ThreatPrediction.id,
        "predicted_at": ThreatPrediction.predicted_at,
        "confidence_score": ThreatPrediction.confidence_score,
        "anomaly_score": ThreatPrediction.anomaly_score,
        "severity": ThreatPrediction.severity,
    }

    def list_paginated(
        self,
        db: Session,
        page: int = 1,
        page_size: int = 25,
        attack_category: Optional[str] = None,
        severity: Optional[str] = None,
        is_malicious: Optional[bool] = None,
        is_anomaly: Optional[bool] = None,
        min_confidence: Optional[float] = None,
        sort_by: str = "predicted_at",
        sort_order: str = "desc",
    ) -> Tuple[list[ThreatPrediction], int]:
        stmt = select(ThreatPrediction).options(joinedload(ThreatPrediction.network_event))

        if attack_category:
            stmt = stmt.where(ThreatPrediction.attack_category == attack_category.strip())
        if severity:
            stmt = stmt.where(ThreatPrediction.severity == severity.strip())
        if is_malicious is not None:
            stmt = stmt.where(ThreatPrediction.is_malicious == is_malicious)
        if is_anomaly is not None:
            stmt = stmt.where(ThreatPrediction.is_anomaly == is_anomaly)
        if min_confidence is not None:
            stmt = stmt.where(ThreatPrediction.confidence_score >= min_confidence)

        stmt = apply_sorting(stmt, ThreatPrediction, sort_by, sort_order, self.SORT_FIELDS, "predicted_at")
        return paginate_select(db, stmt, page, page_size)

    def get_summary(self, db: Session) -> dict[str, object]:
        totals = db.execute(
            select(
                func.count(ThreatPrediction.id),
                func.sum(case((ThreatPrediction.is_malicious.is_(True), 1), else_=0)),
                func.sum(case((ThreatPrediction.is_anomaly.is_(True), 1), else_=0)),
            )
        ).one()

        total_events = int(totals[0] or 0)
        malicious_events = int(totals[1] or 0)
        anomaly_events = int(totals[2] or 0)

        cat_rows = db.execute(
            select(ThreatPrediction.attack_category, func.count(ThreatPrediction.id))
            .group_by(ThreatPrediction.attack_category)
        ).all()
        sev_rows = db.execute(
            select(ThreatPrediction.severity, func.count(ThreatPrediction.id))
            .group_by(ThreatPrediction.severity)
        ).all()

        return {
            "total_events": total_events,
            "malicious_events": malicious_events,
            "normal_events": max(0, total_events - malicious_events),
            "anomaly_events": anomaly_events,
            "by_category": {row[0]: int(row[1]) for row in cat_rows},
            "by_severity": {row[0]: int(row[1]) for row in sev_rows},
        }
