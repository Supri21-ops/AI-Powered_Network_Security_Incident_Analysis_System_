from typing import Optional

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import extract_client_meta, get_current_user, require_roles
from app.core.database import get_db
from app.models.user import User
from app.repositories.incident_repo import IncidentRepository
from app.schemas.common import PaginatedResponse, SortOrder
from app.schemas.incident import (
    ChecklistToggleRequest,
    IncidentAnalysisOut,
    IncidentAssignRequest,
    IncidentCreateRequest,
    IncidentDetailOut,
    IncidentNoteCreate,
    IncidentOut,
    IncidentStatusUpdate,
)
from app.services.ai_analysis_service import ai_analysis_service
from app.services.analytics_service import analytics_service
from app.services.incident_service import incident_service

router = APIRouter(prefix="/incidents", tags=["Incident Management & AI Analysis"])
_incident_repo = IncidentRepository()


@router.get(
    "",
    response_model=PaginatedResponse[IncidentOut],
    summary="List security incidents with filtering, search, sorting, and pagination",
)
def list_incidents(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = Query(default=None),
    attack_category: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    sort_by: str = Query(default="detected_at"),
    sort_order: SortOrder = Query(default="desc"),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedResponse[IncidentOut]:
    items, total = incident_service.list_incidents(
        db=db,
        page=page,
        page_size=page_size,
        status=status_filter,
        severity=severity,
        attack_category=attack_category,
        search=search,
        sort_by=sort_by,
        sort_order=sort_order,
    )
    return PaginatedResponse.build(
        items=[IncidentOut.model_validate(item) for item in items],
        page=page,
        page_size=page_size,
        total_items=total,
    )


@router.post(
    "",
    response_model=IncidentDetailOut,
    status_code=status.HTTP_201_CREATED,
    summary="Manually create a security incident (Admin / Security Analyst)",
)
def create_incident(
    payload: IncidentCreateRequest,
    request: Request,
    actor: User = Depends(require_roles("Admin", "Security Analyst")),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    ip_address, user_agent = extract_client_meta(request)
    created = incident_service.create_manual_incident(
        db=db,
        payload=payload,
        actor=actor,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return IncidentDetailOut.model_validate(created)


@router.get(
    "/{incident_id}",
    response_model=IncidentDetailOut,
    summary="Retrieve full details, assignments, notes, and AI analysis for an incident",
)
def get_incident(
    incident_id: int,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    incident = incident_service.get_incident(db, incident_id)
    return IncidentDetailOut.model_validate(incident)


@router.patch(
    "/{incident_id}/status",
    response_model=IncidentDetailOut,
    summary="Transition incident lifecycle status (Open, Investigating, Contained, Resolved)",
)
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdate,
    request: Request,
    actor: User = Depends(require_roles("Admin", "Security Analyst")),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    ip_address, user_agent = extract_client_meta(request)
    updated = incident_service.update_status(
        db=db,
        incident_id=incident_id,
        payload=payload,
        actor=actor,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return IncidentDetailOut.model_validate(updated)


@router.post(
    "/{incident_id}/assign",
    response_model=IncidentDetailOut,
    summary="Assign an incident to a security analyst",
)
def assign_incident(
    incident_id: int,
    payload: IncidentAssignRequest,
    request: Request,
    actor: User = Depends(require_roles("Admin", "Security Analyst")),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    ip_address, user_agent = extract_client_meta(request)
    updated = incident_service.assign_analyst(
        db=db,
        incident_id=incident_id,
        payload=payload,
        actor=actor,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return IncidentDetailOut.model_validate(updated)


@router.post(
    "/{incident_id}/notes",
    response_model=IncidentDetailOut,
    summary="Append an investigation note to an incident",
)
def add_incident_note(
    incident_id: int,
    payload: IncidentNoteCreate,
    request: Request,
    actor: User = Depends(require_roles("Admin", "Security Analyst")),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    ip_address, user_agent = extract_client_meta(request)
    updated = incident_service.add_note(
        db=db,
        incident_id=incident_id,
        payload=payload,
        actor=actor,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return IncidentDetailOut.model_validate(updated)


@router.post(
    "/{incident_id}/analysis",
    response_model=IncidentAnalysisOut,
    summary="Generate or refresh evidence-grounded AI incident analysis report",
)
def generate_incident_analysis(
    incident_id: int,
    request: Request,
    force_regenerate: bool = Query(default=False),
    actor: User = Depends(require_roles("Admin", "Security Analyst")),
    db: Session = Depends(get_db),
) -> IncidentAnalysisOut:
    ip_address, user_agent = extract_client_meta(request)
    analysis = ai_analysis_service.generate_or_refresh_analysis(
        db=db,
        incident_id=incident_id,
        actor=actor,
        force_regenerate=force_regenerate,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return IncidentAnalysisOut.model_validate(analysis)


@router.get(
    "/{incident_id}/analysis",
    response_model=IncidentAnalysisOut,
    summary="Get existing AI incident analysis (or generate on demand)",
)
def get_incident_analysis(
    incident_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> IncidentAnalysisOut:
    existing = _incident_repo.get_analysis_by_incident(db, incident_id)
    if existing is None:
        existing = ai_analysis_service.generate_or_refresh_analysis(
            db=db,
            incident_id=incident_id,
            actor=current_user,
        )
    return IncidentAnalysisOut.model_validate(existing)


@router.patch(
    "/{incident_id}/analysis/checklist",
    response_model=IncidentAnalysisOut,
    summary="Update completion status of an investigation checklist step",
)
def toggle_checklist_step(
    incident_id: int,
    payload: ChecklistToggleRequest,
    actor: User = Depends(require_roles("Admin", "Security Analyst")),
    db: Session = Depends(get_db),
) -> IncidentAnalysisOut:
    updated = ai_analysis_service.toggle_checklist_step(
        db=db,
        incident_id=incident_id,
        payload=payload,
        actor=actor,
    )
    return IncidentAnalysisOut.model_validate(updated)


@router.get(
    "/{incident_id}/report/pdf",
    summary="Export single incident & AI analysis report as PDF",
)
def export_incident_pdf(
    incident_id: int,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    incident = incident_service.get_incident(db, incident_id)
    pdf_bytes = analytics_service.export_single_incident_pdf(incident, incident.analysis)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{incident.incident_code}-report.pdf"'},
    )
