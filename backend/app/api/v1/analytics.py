from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.database import get_db
from app.models.user import User
from app.schemas.analytics import AnalyticsOverviewOut, DashboardSummaryOut
from app.services.analytics_service import analytics_service

router = APIRouter(prefix="/analytics", tags=["Analytics & Reporting"])


@router.get(
    "/dashboard",
    response_model=DashboardSummaryOut,
    summary="Retrieve real-time security dashboard KPIs and distributions",
)
def get_dashboard_summary(
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DashboardSummaryOut:
    data = analytics_service.get_dashboard_summary(db)
    return DashboardSummaryOut(**data)


@router.get(
    "/overview",
    response_model=AnalyticsOverviewOut,
    summary="Retrieve attack trends, resolution stats, and ML model metrics",
)
def get_analytics_overview(
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnalyticsOverviewOut:
    data = analytics_service.get_analytics_overview(db, start_date=start_date, end_date=end_date)
    return AnalyticsOverviewOut(**data)


@router.get("/export/csv", summary="Export security incidents as CSV")
def export_csv(
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    csv_bytes = analytics_service.export_incidents_csv(db)
    return Response(
        content=csv_bytes,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="security-incidents-report.csv"'},
    )


@router.get("/export/pdf", summary="Export security analytics and incident summary as PDF")
def export_pdf(
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    pdf_bytes = analytics_service.export_analytics_pdf(db)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="security-analytics-report.pdf"'},
    )
