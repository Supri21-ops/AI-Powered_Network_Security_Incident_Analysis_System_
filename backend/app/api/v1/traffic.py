from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import extract_client_meta, get_current_user, require_roles
from app.core.database import get_db
from app.core.exceptions import ResourceNotFoundError
from app.models.user import User
from app.repositories.traffic_repo import NetworkEventRepository
from app.schemas.common import PaginatedResponse, SortOrder
from app.schemas.traffic import (
    BatchIngestResponse,
    BatchNetworkEventCreate,
    NetworkEventCreate,
    NetworkEventOut,
    SimulateTrafficRequest,
)
from app.services.traffic_service import traffic_service

router = APIRouter(prefix="/traffic", tags=["Network Traffic Monitoring"])
_event_repo = NetworkEventRepository()


@router.post(
    "/ingest",
    response_model=NetworkEventOut,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a single network traffic event and run ML classification",
)
def ingest_event(
    payload: NetworkEventCreate,
    request: Request,
    actor: User = Depends(require_roles("Admin", "Security Analyst")),
    db: Session = Depends(get_db),
) -> NetworkEventOut:
    ip_address, user_agent = extract_client_meta(request)
    event = traffic_service.ingest_single(
        db=db,
        payload=payload,
        actor=actor,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return NetworkEventOut.model_validate(event)


@router.post(
    "/ingest/batch",
    response_model=BatchIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Ingest a batch of network events and queue background ML inference",
)
def ingest_batch(
    payload: BatchNetworkEventCreate,
    background_tasks: BackgroundTasks,
    request: Request,
    actor: User = Depends(require_roles("Admin", "Security Analyst")),
    db: Session = Depends(get_db),
) -> BatchIngestResponse:
    ip_address, user_agent = extract_client_meta(request)
    event_ids = traffic_service.prepare_batch_ingestion(
        db=db,
        payloads=payload.events,
        actor=actor,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    background_tasks.add_task(traffic_service.analyze_event_ids_background, event_ids)
    return BatchIngestResponse(
        status="accepted",
        accepted_count=len(event_ids),
        event_ids=event_ids,
        message="Network traffic batch accepted for background ML threat analysis.",
    )


@router.post(
    "/simulate",
    response_model=list[NetworkEventOut],
    status_code=status.HTTP_201_CREATED,
    summary="Generate and analyze simulated network traffic (no privileged packet capture needed)",
)
def simulate_traffic(
    payload: SimulateTrafficRequest,
    request: Request,
    actor: User = Depends(require_roles("Admin", "Security Analyst")),
    db: Session = Depends(get_db),
) -> list[NetworkEventOut]:
    ip_address, user_agent = extract_client_meta(request)
    events = traffic_service.simulate_traffic(
        db=db,
        request_data=payload,
        actor=actor,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return [NetworkEventOut.model_validate(ev) for ev in events]


@router.get(
    "/events",
    response_model=PaginatedResponse[NetworkEventOut],
    summary="List network traffic events with search, filtering, and pagination",
)
def list_events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    search: Optional[str] = Query(default=None),
    protocol: Optional[str] = Query(default=None),
    is_malicious: Optional[bool] = Query(default=None),
    attack_category: Optional[str] = Query(default=None),
    ingestion_source: Optional[str] = Query(default=None),
    sort_by: str = Query(default="timestamp"),
    sort_order: SortOrder = Query(default="desc"),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedResponse[NetworkEventOut]:
    items, total = _event_repo.list_paginated(
        db=db,
        page=page,
        page_size=page_size,
        search=search,
        protocol=protocol,
        is_malicious=is_malicious,
        attack_category=attack_category,
        ingestion_source=ingestion_source,
        sort_by=sort_by,
        sort_order=sort_order,
    )
    return PaginatedResponse.build(
        items=[NetworkEventOut.model_validate(ev) for ev in items],
        page=page,
        page_size=page_size,
        total_items=total,
    )


@router.get(
    "/events/{event_id}",
    response_model=NetworkEventOut,
    summary="Retrieve a single network traffic event and its ML prediction",
)
def get_event(
    event_id: int,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> NetworkEventOut:
    event = _event_repo.get_by_id(db, event_id)
    if event is None:
        raise ResourceNotFoundError("NetworkEvent", event_id)
    return NetworkEventOut.model_validate(event)
