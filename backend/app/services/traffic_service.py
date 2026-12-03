import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import numpy as np
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.core.logging import get_logger
from app.models.base import utc_now
from app.models.network import NetworkEvent, ThreatPrediction
from app.models.user import User
from app.repositories.traffic_repo import NetworkEventRepository
from app.schemas.traffic import NetworkEventCreate, SimulateTrafficRequest
from app.services.audit_service import audit_service
from app.services.incident_service import incident_service
from app.services.ml_service import ml_service
from app.services.realtime_service import realtime_hub

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ml.datasets.sample_generator import generate_synthetic_flows  # noqa: E402

logger = get_logger("app.traffic_service")


def _build_network_event(payload: NetworkEventCreate) -> NetworkEvent:
    duration_sec = max(payload.duration_ms / 1000.0, 0.0001)
    bytes_per_packet = round(payload.byte_count / max(payload.packet_count, 1), 4)
    packets_per_second = round(payload.packet_count / duration_sec, 4)

    return NetworkEvent(
        timestamp=utc_now(),
        source_ip=payload.source_ip,
        destination_ip=payload.destination_ip,
        source_port=payload.source_port,
        destination_port=payload.destination_port,
        protocol=payload.protocol.upper(),
        packet_count=payload.packet_count,
        byte_count=payload.byte_count,
        duration_ms=payload.duration_ms,
        tcp_flags=payload.tcp_flags,
        bytes_per_packet=bytes_per_packet,
        packets_per_second=packets_per_second,
        raw_features=payload.raw_features,
        ingestion_source=payload.ingestion_source,
    )


def _event_to_feature_dict(event: NetworkEvent) -> Dict[str, Any]:
    return {
        "source_port": event.source_port,
        "destination_port": event.destination_port,
        "protocol": event.protocol,
        "packet_count": event.packet_count,
        "byte_count": event.byte_count,
        "duration_ms": event.duration_ms,
        "tcp_flags": event.tcp_flags or "",
    }


class TrafficService:
    def __init__(self) -> None:
        self._event_repo = NetworkEventRepository()
        self.session_factory: Callable[[], Session] = SessionLocal

    def _run_inference_and_attach(self, db: Session, events: List[NetworkEvent]) -> None:
        if not events:
            return
        feature_dicts = [_event_to_feature_dict(ev) for ev in events]
        predictions, model_version_id = ml_service.predict_events(db, feature_dicts)

        for event, pred in zip(events, predictions):
            pred_record = ThreatPrediction(
                network_event_id=event.id,
                model_version_id=model_version_id,
                is_malicious=pred.is_malicious,
                attack_category=pred.attack_category,
                confidence_score=pred.confidence_score,
                anomaly_score=pred.anomaly_score,
                is_anomaly=pred.is_anomaly,
                severity=pred.severity,
                feature_importance=pred.feature_importance,
                predicted_at=utc_now(),
            )
            db.add(pred_record)
            db.flush()

            incident_service.correlate_prediction(db, event, pred_record)

            event_payload = {
                "id": event.id,
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
                "destination_port": event.destination_port,
                "protocol": event.protocol,
                "attack_category": pred.attack_category,
                "severity": pred.severity,
                "is_malicious": pred.is_malicious,
                "confidence_score": pred.confidence_score,
                "timestamp": event.timestamp.isoformat(),
            }
            realtime_hub.emit_sync("network_event", event_payload)
            if pred.is_malicious or pred.is_anomaly:
                realtime_hub.emit_sync("threat_detected", event_payload)

        realtime_hub.emit_sync("dashboard_stats", {"refresh": True})

    def ingest_single(
        self,
        db: Session,
        payload: NetworkEventCreate,
        actor: Optional[User] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> NetworkEvent:
        event = _build_network_event(payload)
        db.add(event)
        db.flush()

        self._run_inference_and_attach(db, [event])

        audit_service.record(
            db,
            action="traffic.ingest",
            resource_type="network_event",
            resource_id=str(event.id),
            actor=actor,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"source_ip": event.source_ip, "protocol": event.protocol},
        )
        db.commit()
        persisted = self._event_repo.get_by_id(db, event.id)
        assert persisted is not None
        return persisted

    def prepare_batch_ingestion(
        self,
        db: Session,
        payloads: List[NetworkEventCreate],
        actor: Optional[User] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> List[int]:
        events = [_build_network_event(p) for p in payloads]
        db.add_all(events)
        db.flush()
        event_ids = [ev.id for ev in events]

        audit_service.record(
            db,
            action="traffic.ingest_batch",
            resource_type="network_event",
            resource_id=f"batch:{len(event_ids)}",
            actor=actor,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"count": len(event_ids)},
        )
        db.commit()
        return event_ids

    def analyze_event_ids_background(
        self,
        event_ids: List[int],
        session_factory: Optional[Callable[[], Session]] = None,
    ) -> None:
        """Background task handler to classify newly ingested events."""
        factory = session_factory or self.session_factory
        with factory() as db:
            try:
                events = self._event_repo.list_by_ids(db, event_ids)
                unscored = [ev for ev in events if ev.prediction is None]
                self._run_inference_and_attach(db, unscored)
                db.commit()
                logger.info("Background ML analysis completed for %d events", len(unscored))
            except Exception as exc:
                db.rollback()
                logger.exception("Background ML analysis failed: %s", exc)

    def simulate_traffic(
        self,
        db: Session,
        request_data: SimulateTrafficRequest,
        actor: Optional[User] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> List[NetworkEvent]:
        """Generate realistic normal/attack traffic flows and run real ML inference."""
        pool_df = generate_synthetic_flows(rows_per_class=max(20, request_data.count), seed=None)
        malicious_count = int(round(request_data.count * request_data.malicious_ratio))
        normal_count = request_data.count - malicious_count

        normal_df = pool_df[pool_df["label"] == "Normal"].sample(
            n=normal_count, replace=normal_count > len(pool_df[pool_df["label"] == "Normal"])
        )
        attack_pool = pool_df[pool_df["label"] != "Normal"]
        attack_df = attack_pool.sample(
            n=malicious_count, replace=malicious_count > len(attack_pool)
        )

        combined = (
            normal_df if malicious_count == 0 else (attack_df if normal_count == 0 else attack_df._append(normal_df))
        ).sample(frac=1.0)

        events: List[NetworkEvent] = []
        for _, row in combined.iterrows():
            event_payload = NetworkEventCreate(
                source_ip=str(row["source_ip"]),
                destination_ip=str(row["destination_ip"]),
                source_port=int(row["source_port"]),
                destination_port=int(row["destination_port"]),
                protocol=str(row["protocol"]),
                packet_count=int(row["packet_count"]),
                byte_count=int(row["byte_count"]),
                duration_ms=float(np.clip(float(row["duration_ms"]), 0.5, 60000.0)),
                tcp_flags=str(row["tcp_flags"]) or None,
                ingestion_source="simulated",
            )
            events.append(_build_network_event(event_payload))

        db.add_all(events)
        db.flush()
        self._run_inference_and_attach(db, events)

        audit_service.record(
            db,
            action="traffic.simulate",
            resource_type="network_event",
            resource_id=f"sim:{len(events)}",
            actor=actor,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "count": request_data.count,
                "malicious_ratio": request_data.malicious_ratio,
            },
        )
        db.commit()

        return [self._event_repo.get_by_id(db, ev.id) for ev in events if ev.id is not None]  # type: ignore[misc]


traffic_service = TrafficService()
