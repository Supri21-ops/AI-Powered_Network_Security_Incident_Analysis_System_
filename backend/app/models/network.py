import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.base import TimestampMixin, utc_now


class ModelVersion(TimestampMixin, Base):
    """Metadata and evaluation metrics for serialized ML models."""

    __tablename__ = "model_versions"
    __table_args__ = (
        UniqueConstraint("name", "version", name="uq_model_name_version"),
        Index("ix_model_versions_type_active", "model_type", "is_active"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    version: Mapped[str] = mapped_column(String(50), nullable=False)
    model_type: Mapped[str] = mapped_column(String(50), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(100), nullable=False)
    artifact_path: Mapped[str] = mapped_column(String(255), nullable=False)
    metrics: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    feature_columns: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    trained_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    predictions: Mapped[List["ThreatPrediction"]] = relationship(
        "ThreatPrediction",
        back_populates="model_version",
    )


class NetworkEvent(TimestampMixin, Base):
    """Ingested network flow / traffic event."""

    __tablename__ = "network_events"
    __table_args__ = (
        Index("ix_network_events_src_dst", "source_ip", "destination_ip"),
        Index("ix_network_events_proto_port", "protocol", "destination_port"),
        Index("ix_network_events_timestamp_desc", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uuid: Mapped[str] = mapped_column(
        String(36),
        default=lambda: str(uuid.uuid4()),
        unique=True,
        nullable=False,
        index=True,
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)
    source_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    destination_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    source_port: Mapped[int] = mapped_column(Integer, nullable=False)
    destination_port: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    protocol: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False)
    byte_count: Mapped[int] = mapped_column(Integer, nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False)
    tcp_flags: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    bytes_per_packet: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    packets_per_second: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    raw_features: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    ingestion_source: Mapped[str] = mapped_column(String(30), default="simulated", nullable=False)

    prediction: Mapped[Optional["ThreatPrediction"]] = relationship(
        "ThreatPrediction",
        back_populates="network_event",
        uselist=False,
        cascade="all, delete-orphan",
    )


class ThreatPrediction(TimestampMixin, Base):
    """ML classification and anomaly detection output for a NetworkEvent."""

    __tablename__ = "threat_predictions"
    __table_args__ = (
        Index("ix_threat_predictions_cat_sev", "attack_category", "severity"),
        Index("ix_threat_predictions_mal_pred", "is_malicious", "predicted_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    network_event_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("network_events.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    model_version_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("model_versions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    is_malicious: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    attack_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False)
    is_anomaly: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    feature_importance: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    predicted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)

    network_event: Mapped["NetworkEvent"] = relationship("NetworkEvent", back_populates="prediction")
    model_version: Mapped[Optional["ModelVersion"]] = relationship("ModelVersion", back_populates="predictions")
    incidents: Mapped[List["SecurityIncident"]] = relationship(
        "SecurityIncident",
        back_populates="threat_prediction",
    )
