from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.database import get_db
from app.models.user import User
from app.repositories.traffic_repo import ModelVersionRepository, ThreatPredictionRepository
from app.schemas.common import PaginatedResponse, SortOrder
from app.schemas.traffic import ModelVersionOut, ThreatPredictionWithEventOut, ThreatSummaryOut
from app.services.ml_service import ml_service

router = APIRouter(prefix="/threats", tags=["Threat Detection & ML Engine"])
_prediction_repo = ThreatPredictionRepository()
_model_repo = ModelVersionRepository()


@router.get(
    "/predictions",
    response_model=PaginatedResponse[ThreatPredictionWithEventOut],
    summary="List ML threat predictions with filtering and pagination",
)
def list_predictions(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    attack_category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    is_malicious: Optional[bool] = Query(default=None),
    is_anomaly: Optional[bool] = Query(default=None),
    min_confidence: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    sort_by: str = Query(default="predicted_at"),
    sort_order: SortOrder = Query(default="desc"),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedResponse[ThreatPredictionWithEventOut]:
    items, total = _prediction_repo.list_paginated(
        db=db,
        page=page,
        page_size=page_size,
        attack_category=attack_category,
        severity=severity,
        is_malicious=is_malicious,
        is_anomaly=is_anomaly,
        min_confidence=min_confidence,
        sort_by=sort_by,
        sort_order=sort_order,
    )
    return PaginatedResponse.build(
        items=[ThreatPredictionWithEventOut.model_validate(item) for item in items],
        page=page,
        page_size=page_size,
        total_items=total,
    )


@router.get(
    "/summary",
    response_model=ThreatSummaryOut,
    summary="Retrieve aggregated ML threat detection statistics",
)
def get_threat_summary(
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ThreatSummaryOut:
    summary = _prediction_repo.get_summary(db)
    return ThreatSummaryOut(**summary)


@router.get(
    "/models",
    response_model=list[ModelVersionOut],
    summary="List registered ML model versions and evaluation metrics",
)
def list_models(
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ModelVersionOut]:
    models = _model_repo.list_all(db)
    if not models:
        ml_service.sync_model_versions(db)
        models = _model_repo.list_all(db)
    return [ModelVersionOut.model_validate(m) for m in models]


@router.post(
    "/models/reload",
    response_model=ModelVersionOut,
    summary="Reload serialized ML artifacts from disk and sync ModelVersion metadata (Admin only)",
)
def reload_models(
    _: User = Depends(require_roles("Admin")),
    db: Session = Depends(get_db),
) -> ModelVersionOut:
    active_model = ml_service.sync_model_versions(db, force_reload=True)
    return ModelVersionOut.model_validate(active_model)
