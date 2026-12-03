from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.base import TimestampMixin, utc_now


class SecurityIncident(TimestampMixin, Base):
    """Tracked cybersecurity incident escalated from threat detections."""

    __tablename__ = "security_incidents"
    __table_args__ = (
        Index("ix_incidents_status_severity", "status", "severity"),
        Index("ix_incidents_detected_at", "detected_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    threat_prediction_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("threat_predictions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    source_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    attack_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), default="Open", nullable=False, index=True)
    confidence_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    investigation_notes: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    threat_prediction: Mapped[Optional["ThreatPrediction"]] = relationship(
        "ThreatPrediction",
        back_populates="incidents",
    )
    assignments: Mapped[List["IncidentAssignment"]] = relationship(
        "IncidentAssignment",
        back_populates="incident",
        cascade="all, delete-orphan",
    )
    analysis: Mapped[Optional["IncidentAnalysis"]] = relationship(
        "IncidentAnalysis",
        back_populates="incident",
        uselist=False,
        cascade="all, delete-orphan",
    )
    notifications: Mapped[List["Notification"]] = relationship(
        "Notification",
        back_populates="incident",
    )


class IncidentAssignment(TimestampMixin, Base):
    """Tracks analyst ownership and assignment history for an incident."""

    __tablename__ = "incident_assignments"
    __table_args__ = (
        Index("ix_incident_assignments_active", "incident_id", "is_active"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("security_incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    analyst_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    assigned_by_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    assigned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    unassigned_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    incident: Mapped["SecurityIncident"] = relationship("SecurityIncident", back_populates="assignments")
    analyst: Mapped["User"] = relationship(
        "User",
        foreign_keys=[analyst_id],
        back_populates="assigned_incidents",
    )


class IncidentAnalysis(TimestampMixin, Base):
    """Structured AI-generated incident analysis report grounded in verified evidence."""

    __tablename__ = "incident_analysis"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("security_incidents.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    analysis_source: Mapped[str] = mapped_column(String(40), nullable=False)
    llm_model: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    incident_summary: Mapped[str] = mapped_column(Text, nullable=False)
    threat_classification: Mapped[str] = mapped_column(Text, nullable=False)
    risk_assessment: Mapped[str] = mapped_column(Text, nullable=False)
    detection_evidence: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    possible_impact: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_response: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    prevention_strategies: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    investigation_checklist: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    verified_facts: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    model_inferences: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    incident: Mapped["SecurityIncident"] = relationship("SecurityIncident", back_populates="analysis")
