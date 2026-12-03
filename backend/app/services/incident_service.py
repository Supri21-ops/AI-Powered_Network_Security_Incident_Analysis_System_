from typing import Optional, Tuple

from sqlalchemy.orm import Session

from app.core.exceptions import AppException, ResourceNotFoundError
from app.models.base import utc_now
from app.models.incident import IncidentAssignment, SecurityIncident
from app.models.network import NetworkEvent, ThreatPrediction
from app.models.system import Notification
from app.models.user import User
from app.repositories.incident_repo import IncidentRepository, NotificationRepository
from app.repositories.user_repo import UserRepository
from app.schemas.incident import (
    IncidentAssignRequest,
    IncidentCreateRequest,
    IncidentNoteCreate,
    IncidentStatusUpdate,
)
from app.services.audit_service import audit_service
from app.services.realtime_service import realtime_hub

VALID_TRANSITIONS: dict[str, set[str]] = {
    "Open": {"Investigating", "Contained", "Resolved"},
    "Investigating": {"Open", "Contained", "Resolved"},
    "Contained": {"Investigating", "Resolved"},
    "Resolved": {"Investigating"},
}


class IncidentService:
    def __init__(self) -> None:
        self._repo = IncidentRepository()
        self._notif_repo = NotificationRepository()
        self._user_repo = UserRepository()

    def _next_incident_code(self, db: Session) -> str:
        year = utc_now().year
        count = self._repo.count_all(db) + 1
        return f"INC-{year}-{count:04d}"

    def correlate_prediction(
        self,
        db: Session,
        event: NetworkEvent,
        prediction: ThreatPrediction,
    ) -> Optional[SecurityIncident]:
        """Create or correlate a SecurityIncident when a malicious/high-risk prediction is made."""
        if not prediction.is_malicious and not (prediction.is_anomaly and prediction.severity in {"High", "Critical"}):
            return None

        existing = self._repo.find_active_similar(
            db,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            attack_category=prediction.attack_category,
        )
        if existing is not None:
            # Escalate severity/confidence if the newer flow is stronger
            severity_rank = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
            if severity_rank.get(prediction.severity, 0) > severity_rank.get(existing.severity, 0):
                existing.severity = prediction.severity
            if prediction.confidence_score > existing.confidence_score:
                existing.confidence_score = prediction.confidence_score
            existing.investigation_notes = [
                *existing.investigation_notes,
                {
                    "author": "ml-correlation-engine",
                    "timestamp": utc_now().isoformat(),
                    "note": (
                        f"Correlated additional {prediction.attack_category} flow "
                        f"({event.protocol}:{event.destination_port}, "
                        f"confidence={prediction.confidence_score:.2f}, anomaly={prediction.anomaly_score:.2f})."
                    ),
                },
            ]
            db.flush()
            return existing

        incident = SecurityIncident(
            incident_code=self._next_incident_code(db),
            title=f"{prediction.attack_category} detected from {event.source_ip}",
            description=(
                f"Automated ML threat engine flagged {prediction.attack_category} activity "
                f"from {event.source_ip}:{event.source_port} to {event.destination_ip}:{event.destination_port} "
                f"over {event.protocol} ({event.packet_count} packets, {event.byte_count} bytes)."
            ),
            threat_prediction_id=prediction.id,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            attack_category=prediction.attack_category,
            severity=prediction.severity,
            status="Open",
            confidence_score=prediction.confidence_score,
            investigation_notes=[
                {
                    "author": "ml-correlation-engine",
                    "timestamp": utc_now().isoformat(),
                    "note": "Incident automatically created from ML threat detection.",
                }
            ],
            detected_at=utc_now(),
        )
        db.add(incident)
        db.flush()

        if incident.severity in {"High", "Critical"}:
            notif = Notification(
                user_id=None,
                incident_id=incident.id,
                title=f"{incident.severity} Incident: {incident.incident_code}",
                message=incident.title,
                severity=incident.severity,
                category="critical_incident" if incident.severity == "Critical" else "threat_alert",
                is_read=False,
            )
            db.add(notif)
            db.flush()

            realtime_hub.emit_sync(
                "critical_incident",
                {
                    "id": incident.id,
                    "incident_code": incident.incident_code,
                    "title": incident.title,
                    "severity": incident.severity,
                    "attack_category": incident.attack_category,
                    "source_ip": incident.source_ip,
                    "detected_at": incident.detected_at.isoformat(),
                },
            )
        return incident

    def create_manual_incident(
        self,
        db: Session,
        payload: IncidentCreateRequest,
        actor: User,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> SecurityIncident:
        incident = SecurityIncident(
            incident_code=self._next_incident_code(db),
            title=payload.title,
            description=payload.description,
            threat_prediction_id=payload.threat_prediction_id,
            source_ip=payload.source_ip,
            destination_ip=payload.destination_ip,
            attack_category=payload.attack_category,
            severity=payload.severity,
            status="Open",
            confidence_score=payload.confidence_score,
            investigation_notes=[
                {
                    "author": actor.username,
                    "timestamp": utc_now().isoformat(),
                    "note": "Incident manually opened by analyst.",
                }
            ],
            detected_at=utc_now(),
        )
        db.add(incident)
        db.flush()

        audit_service.record(
            db,
            action="incident.create",
            resource_type="security_incident",
            resource_id=str(incident.id),
            actor=actor,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"incident_code": incident.incident_code, "severity": incident.severity},
        )
        db.commit()
        loaded = self._repo.get_by_id(db, incident.id)
        assert loaded is not None
        realtime_hub.emit_sync(
            "incident_updated",
            {"id": loaded.id, "incident_code": loaded.incident_code, "status": loaded.status},
        )
        return loaded

    def list_incidents(
        self,
        db: Session,
        page: int,
        page_size: int,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        attack_category: Optional[str] = None,
        search: Optional[str] = None,
        sort_by: str = "detected_at",
        sort_order: str = "desc",
    ) -> Tuple[list[SecurityIncident], int]:
        return self._repo.list_paginated(
            db=db,
            page=page,
            page_size=page_size,
            status=status,
            severity=severity,
            attack_category=attack_category,
            search=search,
            sort_by=sort_by,
            sort_order=sort_order,
        )

    def get_incident(self, db: Session, incident_id: int) -> SecurityIncident:
        incident = self._repo.get_by_id(db, incident_id)
        if incident is None:
            raise ResourceNotFoundError("SecurityIncident", incident_id)
        return incident

    def update_status(
        self,
        db: Session,
        incident_id: int,
        payload: IncidentStatusUpdate,
        actor: User,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> SecurityIncident:
        incident = self.get_incident(db, incident_id)
        if payload.status != incident.status:
            allowed = VALID_TRANSITIONS.get(incident.status, set())
            if payload.status not in allowed:
                raise AppException(
                    f"Cannot transition incident from '{incident.status}' to '{payload.status}'",
                    status_code=400,
                    error_code="INVALID_STATUS_TRANSITION",
                )

        previous_status = incident.status
        incident.status = payload.status
        if payload.status == "Resolved":
            incident.resolved_at = utc_now()
        elif previous_status == "Resolved" and payload.status != "Resolved":
            incident.resolved_at = None

        note_text = payload.note or f"Status transitioned from {previous_status} to {payload.status}."
        incident.investigation_notes = [
            *incident.investigation_notes,
            {
                "author": actor.username,
                "timestamp": utc_now().isoformat(),
                "note": note_text,
            },
        ]

        audit_service.record(
            db,
            action="incident.status_update",
            resource_type="security_incident",
            resource_id=str(incident.id),
            actor=actor,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"from": previous_status, "to": payload.status},
        )
        db.commit()
        updated = self.get_incident(db, incident_id)
        realtime_hub.emit_sync(
            "incident_updated",
            {"id": updated.id, "incident_code": updated.incident_code, "status": updated.status},
        )
        return updated

    def assign_analyst(
        self,
        db: Session,
        incident_id: int,
        payload: IncidentAssignRequest,
        actor: User,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> SecurityIncident:
        incident = self.get_incident(db, incident_id)
        analyst = self._user_repo.get_by_id(db, payload.analyst_id)
        if analyst is None or not analyst.is_active:
            raise ResourceNotFoundError("Analyst", payload.analyst_id)

        for assignment in incident.assignments:
            if assignment.is_active:
                assignment.is_active = False
                assignment.unassigned_at = utc_now()

        db.add(
            IncidentAssignment(
                incident_id=incident.id,
                analyst_id=analyst.id,
                assigned_by_id=actor.id,
                notes=payload.notes,
                is_active=True,
                assigned_at=utc_now(),
            )
        )

        db.add(
            Notification(
                user_id=analyst.id,
                incident_id=incident.id,
                title=f"Assigned to {incident.incident_code}",
                message=f"You have been assigned to investigate: {incident.title}",
                severity=incident.severity,
                category="assignment",
                is_read=False,
            )
        )

        incident.investigation_notes = [
            *incident.investigation_notes,
            {
                "author": actor.username,
                "timestamp": utc_now().isoformat(),
                "note": f"Assigned incident to {analyst.username}.",
            },
        ]

        audit_service.record(
            db,
            action="incident.assign",
            resource_type="security_incident",
            resource_id=str(incident.id),
            actor=actor,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"analyst_id": analyst.id, "analyst_username": analyst.username},
        )
        db.commit()
        updated = self.get_incident(db, incident_id)
        realtime_hub.emit_sync(
            "incident_updated",
            {"id": updated.id, "incident_code": updated.incident_code, "status": updated.status},
        )
        return updated

    def add_note(
        self,
        db: Session,
        incident_id: int,
        payload: IncidentNoteCreate,
        actor: User,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> SecurityIncident:
        incident = self.get_incident(db, incident_id)
        incident.investigation_notes = [
            *incident.investigation_notes,
            {
                "author": actor.username,
                "timestamp": utc_now().isoformat(),
                "note": payload.note,
            },
        ]
        audit_service.record(
            db,
            action="incident.note_add",
            resource_type="security_incident",
            resource_id=str(incident.id),
            actor=actor,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        db.commit()
        return self.get_incident(db, incident_id)


incident_service = IncidentService()
