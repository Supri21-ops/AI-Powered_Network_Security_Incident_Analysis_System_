import csv
import io
from datetime import datetime
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.models.incident import IncidentAnalysis, SecurityIncident
from app.models.network import ModelVersion, NetworkEvent, ThreatPrediction
from app.repositories.traffic_repo import ModelVersionRepository


class AnalyticsService:
    def __init__(self) -> None:
        self._model_repo = ModelVersionRepository()

    def get_dashboard_summary(self, db: Session) -> Dict[str, Any]:
        total_events = int(db.execute(select(func.count(NetworkEvent.id))).scalar_one() or 0)
        pred_counts = db.execute(
            select(
                func.sum(case((ThreatPrediction.is_malicious.is_(True), 1), else_=0)),
                func.sum(case((ThreatPrediction.is_malicious.is_(False), 1), else_=0)),
            )
        ).one()
        detected_threats = int(pred_counts[0] or 0)
        normal_events = int(pred_counts[1] or 0)

        inc_counts = db.execute(
            select(
                func.count(SecurityIncident.id),
                func.sum(case((SecurityIncident.severity == "Critical", 1), else_=0)),
                func.sum(case((SecurityIncident.status == "Open", 1), else_=0)),
            )
        ).one()
        total_incidents = int(inc_counts[0] or 0)
        critical_incidents = int(inc_counts[1] or 0)
        open_incidents = int(inc_counts[2] or 0)

        attack_rows = db.execute(
            select(ThreatPrediction.attack_category, func.count(ThreatPrediction.id))
            .group_by(ThreatPrediction.attack_category)
        ).all()
        severity_rows = db.execute(
            select(ThreatPrediction.severity, func.count(ThreatPrediction.id))
            .group_by(ThreatPrediction.severity)
        ).all()
        status_rows = db.execute(
            select(SecurityIncident.status, func.count(SecurityIncident.id))
            .group_by(SecurityIncident.status)
        ).all()

        recent_incidents_rows = list(
            db.execute(
                select(SecurityIncident)
                .order_by(SecurityIncident.detected_at.desc())
                .limit(6)
            ).scalars().all()
        )

        return {
            "total_events": total_events,
            "detected_threats": detected_threats,
            "normal_events": normal_events,
            "critical_incidents": critical_incidents,
            "open_incidents": open_incidents,
            "total_incidents": total_incidents,
            "attack_distribution": [{"name": row[0], "value": int(row[1])} for row in attack_rows],
            "severity_distribution": [{"name": row[0], "value": int(row[1])} for row in severity_rows],
            "traffic_breakdown": [
                {"name": "Normal", "value": normal_events},
                {"name": "Malicious", "value": detected_threats},
            ],
            "incident_status_breakdown": [{"name": row[0], "value": int(row[1])} for row in status_rows],
            "recent_incidents": [
                {
                    "id": inc.id,
                    "incident_code": inc.incident_code,
                    "title": inc.title,
                    "attack_category": inc.attack_category,
                    "severity": inc.severity,
                    "status": inc.status,
                    "source_ip": inc.source_ip,
                    "detected_at": inc.detected_at.isoformat(),
                }
                for inc in recent_incidents_rows
            ],
        }

    def get_analytics_overview(
        self,
        db: Session,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        pred_stmt = select(ThreatPrediction)
        inc_stmt = select(SecurityIncident)
        if start_date is not None:
            pred_stmt = pred_stmt.where(ThreatPrediction.predicted_at >= start_date)
            inc_stmt = inc_stmt.where(SecurityIncident.detected_at >= start_date)
        if end_date is not None:
            pred_stmt = pred_stmt.where(ThreatPrediction.predicted_at <= end_date)
            inc_stmt = inc_stmt.where(SecurityIncident.detected_at <= end_date)

        predictions = list(db.execute(pred_stmt.order_by(ThreatPrediction.predicted_at.asc())).scalars().all())
        incidents = list(db.execute(inc_stmt).scalars().all())

        # Group trends by day
        trend_buckets: Dict[str, Dict[str, int]] = {}
        category_counts: Dict[str, int] = {}
        for pred in predictions:
            day_key = pred.predicted_at.strftime("%Y-%m-%d")
            bucket = trend_buckets.setdefault(day_key, {"date": day_key, "normal": 0, "malicious": 0, "anomalies": 0})
            if pred.is_malicious:
                bucket["malicious"] += 1
            else:
                bucket["normal"] += 1
            if pred.is_anomaly:
                bucket["anomalies"] += 1
            category_counts[pred.attack_category] = category_counts.get(pred.attack_category, 0) + 1

        status_counts: Dict[str, int] = {"Open": 0, "Investigating": 0, "Contained": 0, "Resolved": 0}
        resolution_minutes: List[float] = []
        for inc in incidents:
            status_counts[inc.status] = status_counts.get(inc.status, 0) + 1
            if inc.resolved_at and inc.detected_at:
                delta = (inc.resolved_at - inc.detected_at).total_seconds() / 60.0
                resolution_minutes.append(max(0.0, delta))

        avg_resolution = round(sum(resolution_minutes) / len(resolution_minutes), 2) if resolution_minutes else 0.0
        total_inc = len(incidents)
        resolved_count = status_counts.get("Resolved", 0)

        models = self._model_repo.list_all(db)
        model_perf = [
            {
                "name": m.name,
                "version": m.version,
                "model_type": m.model_type,
                "algorithm": m.algorithm,
                "is_active": m.is_active,
                "metrics": m.metrics,
            }
            for m in models
        ]

        return {
            "attack_trends": list(trend_buckets.values()),
            "threat_distribution": [{"name": k, "value": v} for k, v in category_counts.items()],
            "resolution_stats": {
                "total_incidents": total_inc,
                "resolved_incidents": resolved_count,
                "resolution_rate": round((resolved_count / total_inc) * 100, 1) if total_inc else 0.0,
                "avg_resolution_minutes": avg_resolution,
                "by_status": status_counts,
            },
            "model_performance": model_perf,
        }

    def export_incidents_csv(self, db: Session) -> bytes:
        incidents = list(
            db.execute(select(SecurityIncident).order_by(SecurityIncident.detected_at.desc())).scalars().all()
        )
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Incident Code",
                "Title",
                "Attack Category",
                "Severity",
                "Status",
                "Source IP",
                "Destination IP",
                "Confidence",
                "Detected At",
                "Resolved At",
            ]
        )
        for inc in incidents:
            writer.writerow(
                [
                    inc.incident_code,
                    inc.title,
                    inc.attack_category,
                    inc.severity,
                    inc.status,
                    inc.source_ip,
                    inc.destination_ip or "",
                    f"{inc.confidence_score:.4f}",
                    inc.detected_at.isoformat(),
                    inc.resolved_at.isoformat() if inc.resolved_at else "",
                ]
            )
        return buf.getvalue().encode("utf-8")

    def export_analytics_pdf(self, db: Session) -> bytes:
        summary = self.get_dashboard_summary(db)
        incidents = list(
            db.execute(select(SecurityIncident).order_by(SecurityIncident.detected_at.desc()).limit(25)).scalars().all()
        )
        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=letter)
        styles = getSampleStyleSheet()
        elements: list[Any] = [
            Paragraph("Network Security Incident & Threat Analytics Report", styles["Title"]),
            Spacer(1, 10),
            Paragraph(
                f"Total Events: {summary['total_events']} | Detected Threats: {summary['detected_threats']} | "
                f"Open Incidents: {summary['open_incidents']} | Critical Incidents: {summary['critical_incidents']}",
                styles["Normal"],
            ),
            Spacer(1, 14),
        ]

        table_data = [["Code", "Category", "Severity", "Status", "Source IP", "Confidence"]]
        for inc in incidents:
            table_data.append(
                [
                    inc.incident_code,
                    inc.attack_category,
                    inc.severity,
                    inc.status,
                    inc.source_ip,
                    f"{inc.confidence_score:.2%}",
                ]
            )
        table = Table(table_data, repeatRows=1)
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172334")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        elements.append(table)
        doc.build(elements)
        return buf.getvalue()

    def export_single_incident_pdf(self, incident: SecurityIncident, analysis: Optional[IncidentAnalysis]) -> bytes:
        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=letter)
        styles = getSampleStyleSheet()
        elements: list[Any] = [
            Paragraph(f"Security Incident Report: {incident.incident_code}", styles["Title"]),
            Spacer(1, 8),
            Paragraph(f"<b>Title:</b> {incident.title}", styles["Normal"]),
            Paragraph(
                f"<b>Category:</b> {incident.attack_category} | <b>Severity:</b> {incident.severity} | "
                f"<b>Status:</b> {incident.status} | <b>Confidence:</b> {incident.confidence_score:.2%}",
                styles["Normal"],
            ),
            Paragraph(
                f"<b>Source IP:</b> {incident.source_ip} | <b>Destination IP:</b> {incident.destination_ip or 'N/A'}",
                styles["Normal"],
            ),
            Spacer(1, 12),
        ]
        if analysis is not None:
            sections = [
                ("1. Incident Summary", analysis.incident_summary),
                ("2. Threat Classification", analysis.threat_classification),
                ("3. Risk Assessment", analysis.risk_assessment),
                ("4. Detection Evidence", " | ".join(analysis.detection_evidence)),
                ("5. Possible Impact", analysis.possible_impact),
                ("6. Recommended Response", " | ".join(analysis.recommended_response)),
                ("7. Prevention Strategies", " | ".join(analysis.prevention_strategies)),
            ]
            for heading, body in sections:
                elements.append(Paragraph(f"<b>{heading}</b>", styles["Heading3"]))
                elements.append(Paragraph(body, styles["Normal"]))
                elements.append(Spacer(1, 6))
        else:
            elements.append(Paragraph(incident.description, styles["Normal"]))

        doc.build(elements)
        return buf.getvalue()


analytics_service = AnalyticsService()
