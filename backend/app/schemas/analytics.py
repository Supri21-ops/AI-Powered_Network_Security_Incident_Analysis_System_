from typing import Any, Dict, List

from pydantic import BaseModel


class DashboardSummaryOut(BaseModel):
    total_events: int
    detected_threats: int
    normal_events: int
    critical_incidents: int
    open_incidents: int
    total_incidents: int
    attack_distribution: List[Dict[str, Any]]
    severity_distribution: List[Dict[str, Any]]
    traffic_breakdown: List[Dict[str, Any]]
    incident_status_breakdown: List[Dict[str, Any]]
    recent_incidents: List[Dict[str, Any]]


class AnalyticsOverviewOut(BaseModel):
    attack_trends: List[Dict[str, Any]]
    threat_distribution: List[Dict[str, Any]]
    resolution_stats: Dict[str, Any]
    model_performance: List[Dict[str, Any]]
