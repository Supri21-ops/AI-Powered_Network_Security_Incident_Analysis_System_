from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.security import sanitize_text


class NetworkEventCreate(BaseModel):
    source_ip: str = Field(..., min_length=7, max_length=45)
    destination_ip: str = Field(..., min_length=7, max_length=45)
    source_port: int = Field(..., ge=0, le=65535)
    destination_port: int = Field(..., ge=0, le=65535)
    protocol: str = Field(..., min_length=1, max_length=20)
    packet_count: int = Field(..., ge=1, le=10_000_000)
    byte_count: int = Field(..., ge=0, le=1_000_000_000)
    duration_ms: float = Field(..., gt=0, le=86_400_000)
    tcp_flags: Optional[str] = Field(default=None, max_length=32)
    ingestion_source: Literal["simulated", "api", "live_capture"] = "api"
    raw_features: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("source_ip", "destination_ip", "protocol")
    @classmethod
    def clean_fields(cls, value: str) -> str:
        return sanitize_text(value)

    @field_validator("tcp_flags")
    @classmethod
    def clean_flags(cls, value: Optional[str]) -> Optional[str]:
        return sanitize_text(value) if value is not None else None


class BatchNetworkEventCreate(BaseModel):
    events: List[NetworkEventCreate] = Field(..., min_length=1, max_length=500)


class SimulateTrafficRequest(BaseModel):
    count: int = Field(default=20, ge=1, le=200)
    malicious_ratio: float = Field(default=0.35, ge=0.0, le=1.0)


class ThreatPredictionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    network_event_id: int
    model_version_id: Optional[int] = None
    is_malicious: bool
    attack_category: str
    confidence_score: float
    anomaly_score: float
    is_anomaly: bool
    severity: str
    feature_importance: Dict[str, Any]
    predicted_at: datetime


class NetworkEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_uuid: str
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    packet_count: int
    byte_count: int
    duration_ms: float
    tcp_flags: Optional[str] = None
    bytes_per_packet: float
    packets_per_second: float
    ingestion_source: str
    prediction: Optional[ThreatPredictionOut] = None


class ThreatPredictionWithEventOut(ThreatPredictionOut):
    network_event: NetworkEventOut


class BatchIngestResponse(BaseModel):
    status: str
    accepted_count: int
    event_ids: List[int]
    message: str


class ModelVersionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    version: str
    model_type: str
    algorithm: str
    artifact_path: str
    metrics: Dict[str, Any]
    feature_columns: List[str]
    is_active: bool
    trained_at: datetime


class ThreatSummaryOut(BaseModel):
    total_events: int
    malicious_events: int
    normal_events: int
    anomaly_events: int
    by_category: Dict[str, int]
    by_severity: Dict[str, int]
