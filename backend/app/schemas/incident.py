from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.security import sanitize_text

IncidentStatus = Literal["Open", "Investigating", "Contained", "Resolved"]
SeverityLevel = Literal["Low", "Medium", "High", "Critical"]


class IncidentAssignmentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    analyst_id: int
    assigned_by_id: Optional[int] = None
    notes: Optional[str] = None
    is_active: bool
    assigned_at: datetime
    unassigned_at: Optional[datetime] = None


class IncidentAnalysisOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    analysis_source: str
    llm_model: Optional[str] = None
    incident_summary: str
    threat_classification: str
    risk_assessment: str
    detection_evidence: List[str]
    possible_impact: str
    recommended_response: List[str]
    prevention_strategies: List[str]
    investigation_checklist: List[Dict[str, Any]]
    verified_facts: Dict[str, Any]
    model_inferences: Dict[str, Any]
    generated_at: datetime


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_code: str
    title: str
    description: str
    threat_prediction_id: Optional[int] = None
    source_ip: str
    destination_ip: Optional[str] = None
    attack_category: str
    severity: str
    status: str
    confidence_score: float
    investigation_notes: List[Dict[str, Any]]
    detected_at: datetime
    resolved_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class IncidentDetailOut(IncidentOut):
    assignments: List[IncidentAssignmentOut] = Field(default_factory=list)
    analysis: Optional[IncidentAnalysisOut] = None


class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=4, max_length=255)
    description: str = Field(..., min_length=8, max_length=4000)
    source_ip: str = Field(..., min_length=7, max_length=45)
    destination_ip: Optional[str] = Field(default=None, max_length=45)
    attack_category: str = Field(..., min_length=2, max_length=64)
    severity: SeverityLevel = "Medium"
    threat_prediction_id: Optional[int] = None
    confidence_score: float = Field(default=0.75, ge=0.0, le=1.0)

    @field_validator("title", "description", "source_ip", "attack_category")
    @classmethod
    def clean_fields(cls, value: str) -> str:
        return sanitize_text(value)


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatus
    note: Optional[str] = Field(default=None, max_length=2000)

    @field_validator("note")
    @classmethod
    def clean_note(cls, value: Optional[str]) -> Optional[str]:
        return sanitize_text(value) if value is not None else None


class IncidentAssignRequest(BaseModel):
    analyst_id: int = Field(..., ge=1)
    notes: Optional[str] = Field(default=None, max_length=1000)

    @field_validator("notes")
    @classmethod
    def clean_notes(cls, value: Optional[str]) -> Optional[str]:
        return sanitize_text(value) if value is not None else None


class IncidentNoteCreate(BaseModel):
    note: str = Field(..., min_length=2, max_length=2000)

    @field_validator("note")
    @classmethod
    def clean_note(cls, value: str) -> str:
        return sanitize_text(value)


class ChecklistToggleRequest(BaseModel):
    step_index: int = Field(..., ge=0)
    completed: bool


class NotificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: Optional[int] = None
    incident_id: Optional[int] = None
    title: str
    message: str
    severity: str
    category: str
    is_read: bool
    read_at: Optional[datetime] = None
    created_at: datetime
