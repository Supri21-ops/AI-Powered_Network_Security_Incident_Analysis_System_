import json
from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.models.base import utc_now
from app.models.incident import IncidentAnalysis, SecurityIncident
from app.models.user import User
from app.repositories.incident_repo import IncidentRepository
from app.schemas.incident import ChecklistToggleRequest
from app.services.audit_service import audit_service
from app.services.incident_service import incident_service

logger = get_logger("app.ai_analysis")


CATEGORY_GUIDANCE: Dict[str, Dict[str, Any]] = {
    "DoS": {
        "impact": "Service degradation or availability outage on target application ports due to connection-table or bandwidth exhaustion.",
        "response": [
            "Apply immediate rate limiting or SYN cookies at edge firewall/load balancer for the targeted destination port.",
            "Temporarily block or tarpit the offending source IP after verifying it is not a shared NAT gateway.",
            "Inspect target host socket states (e.g., SYN_RECV backlog) and resource utilization.",
        ],
        "prevention": [
            "Enable SYN flood protection and per-IP connection rate caps at ingress.",
            "Deploy upstream DDoS/DoS scrubbing and auto-scaling health checks.",
            "Configure shorter half-open TCP timeout thresholds.",
        ],
        "checklist": [
            "Verify target service availability and current active connection count",
            "Confirm whether source IP is external or spoofed internal address",
            "Inspect web/proxy logs for matching HTTP/TCP flood timestamps",
            "Apply ingress rate limit or temporary IP block rule",
            "Document mitigation outcome and monitor traffic baseline for 15 minutes",
        ],
    },
    "DDoS": {
        "impact": "High-volume traffic flood risking full network link saturation, upstream outages, and widespread service downtime.",
        "response": [
            "Activate volumetric traffic scrubbing / BGP flowspec or CDN mitigation rules immediately.",
            "Isolate non-essential services and prioritize critical control-plane traffic.",
            "Aggregate correlated source prefixes across edge routers to confirm distributed botnet pattern.",
        ],
        "prevention": [
            "Use Anycast/CDN DDoS protection in front of public-facing endpoints.",
            "Enforce ingress ACL filtering for unnecessary UDP/ICMP amplification ports.",
            "Maintain tested incident runbooks and ISP emergency escalation contacts.",
        ],
        "checklist": [
            "Measure ingress interface utilization and packet-per-second spikes",
            "Identify top targeted VIPs, ports, and protocols (UDP/TCP/ICMP)",
            "Engage upstream scrubbing or cloud WAF/DDoS protection profile",
            "Verify downstream database and backend health during mitigation",
            "Capture post-mitigation flow telemetry for model retraining",
        ],
    },
    "Port Scanning": {
        "impact": "Reconnaissance activity mapping exposed services, patch levels, and potential lateral movement paths.",
        "response": [
            "Audit which ports responded with SYN-ACK versus RST to determine exposed attack surface.",
            "Block or quarantine the scanning source IP if unauthorized.",
            "Correlate the source IP against recent authentication logs and threat intelligence feeds.",
        ],
        "prevention": [
            "Enforce default-deny firewall policies and micro-segmentation between subnets.",
            "Disable unused listening services and restrict management ports behind VPN/bastion.",
            "Enable port-scan thresholds on IDS/IPS sensors.",
        ],
        "checklist": [
            "List all destination ports probed by the source IP in the last 30 minutes",
            "Verify no unintended services responded with open port handshakes",
            "Check if follow-on exploitation or brute-force attempts occurred",
            "Add temporary block or watchlist rule for scanning IP",
        ],
    },
    "Brute Force": {
        "impact": "Unauthorized credential compromise risk on administrative or file-transfer services (SSH, RDP, FTP, SMB).",
        "response": [
            "Inspect authentication logs on the target host for any successful logins from the source IP.",
            "Enforce immediate IP ban/fail2ban rule and require MFA/key-based authentication.",
            "Reset credentials and revoke active sessions for any targeted accounts showing anomalies.",
        ],
        "prevention": [
            "Disable password-based SSH logins in favor of hardware-backed or key-based auth.",
            "Restrict management ports (22, 3389, 445) to trusted VPN/bastion CIDRs only.",
            "Implement progressive account lockout and MFA everywhere.",
        ],
        "checklist": [
            "Review host auth logs (/var/log/auth.log or Windows Security Event 4625/4624)",
            "Confirm zero unauthorized successful authentications from source IP",
            "Verify target account MFA and password hygiene",
            "Apply network ACL restriction on exposed authentication port",
        ],
    },
    "Suspicious Traffic": {
        "impact": "Potential command-and-control (C2) beaconing, unauthorized tunneling, or staged data exfiltration.",
        "response": [
            "Isolate the originating internal endpoint from sensitive subnets pending host triage.",
            "Capture process-to-socket mappings (e.g., EDR/netstat) to identify the initiating binary.",
            "Block outbound communication to the suspicious external IP/port at the egress firewall.",
        ],
        "prevention": [
            "Enforce strict egress filtering and DNS/TLS inspection for non-standard ports.",
            "Deploy EDR behavioral monitoring to catch unauthorized outbound sockets.",
            "Conduct periodic baseline reviews of outbound data transfer volumes.",
        ],
        "checklist": [
            "Identify host and process responsible for outbound flow",
            "Check destination IP/port reputation and DNS query history",
            "Inspect payload volume for signs of staged data exfiltration",
            "Quarantine endpoint if unauthorized persistence is discovered",
        ],
    },
}


class AIAnalysisService:
    def __init__(self) -> None:
        self._repo = IncidentRepository()

    def _collect_evidence(self, incident: SecurityIncident) -> tuple[Dict[str, Any], Dict[str, Any], List[str]]:
        prediction = incident.threat_prediction
        event = prediction.network_event if prediction else None

        verified_facts: Dict[str, Any] = {
            "incident_code": incident.incident_code,
            "detected_at": incident.detected_at.isoformat(),
            "source_ip": incident.source_ip,
            "destination_ip": incident.destination_ip or "unspecified",
            "incident_status": incident.status,
        }
        evidence_lines: List[str] = [
            f"Observed source IP {incident.source_ip} targeting {incident.destination_ip or 'unspecified destination'}."
        ]

        if event is not None:
            verified_facts.update(
                {
                    "protocol": event.protocol,
                    "source_port": event.source_port,
                    "destination_port": event.destination_port,
                    "packet_count": event.packet_count,
                    "byte_count": event.byte_count,
                    "duration_ms": event.duration_ms,
                    "bytes_per_packet": round(event.bytes_per_packet, 2),
                    "packets_per_second": round(event.packets_per_second, 2),
                    "tcp_flags": event.tcp_flags or "none",
                    "ingestion_source": event.ingestion_source,
                }
            )
            evidence_lines.append(
                f"Verified telemetry: {event.protocol} flow from port {event.source_port} to port {event.destination_port} "
                f"with {event.packet_count} packets ({event.byte_count} bytes) over {event.duration_ms} ms "
                f"({event.packets_per_second:.1f} pkt/s, {event.bytes_per_packet:.1f} bytes/pkt)."
            )

        model_inferences: Dict[str, Any] = {
            "predicted_attack_category": incident.attack_category,
            "assigned_severity": incident.severity,
            "confidence_score": round(incident.confidence_score, 4),
        }
        if prediction is not None:
            model_inferences.update(
                {
                    "is_malicious_prediction": prediction.is_malicious,
                    "anomaly_detected": prediction.is_anomaly,
                    "anomaly_score": round(prediction.anomaly_score, 4),
                    "top_feature_importances": prediction.feature_importance,
                }
            )
            evidence_lines.append(
                f"ML prediction: Random Forest classified flow as '{prediction.attack_category}' "
                f"(confidence {prediction.confidence_score:.2%}); Isolation Forest anomaly score is "
                f"{prediction.anomaly_score:.2f} (anomalous={prediction.is_anomaly})."
            )
        return verified_facts, model_inferences, evidence_lines

    def _build_deterministic_report(
        self,
        incident: SecurityIncident,
        verified_facts: Dict[str, Any],
        model_inferences: Dict[str, Any],
        evidence_lines: List[str],
    ) -> Dict[str, Any]:
        guidance = CATEGORY_GUIDANCE.get(
            incident.attack_category,
            CATEGORY_GUIDANCE["Suspicious Traffic"],
        )
        proto_str = verified_facts.get("protocol", "network")
        dst_port = verified_facts.get("destination_port", "unknown")

        return {
            "analysis_source": "deterministic_fallback",
            "llm_model": "evidence-grounded-rule-engine",
            "incident_summary": (
                f"Incident {incident.incident_code} was triggered on {verified_facts['detected_at']} "
                f"following {proto_str} traffic from {incident.source_ip} toward "
                f"{incident.destination_ip or 'internal target'} (port {dst_port}). "
                f"The ML engine predicted '{incident.attack_category}' with "
                f"{incident.confidence_score:.1%} confidence and assigned {incident.severity} severity."
            ),
            "threat_classification": (
                f"Model classification: {incident.attack_category} (confidence {incident.confidence_score:.1%}, "
                f"anomaly flag={model_inferences.get('anomaly_detected', False)}). "
                f"Note: Classification is an ML inference derived from flow statistics and requires analyst corroboration."
            ),
            "risk_assessment": (
                f"Assessed Risk: {incident.severity}. Based on observed flow attributes and predicted "
                f"{incident.attack_category} behavior, this event warrants prioritized triage under status '{incident.status}'."
            ),
            "detection_evidence": evidence_lines,
            "possible_impact": guidance["impact"],
            "recommended_response": guidance["response"],
            "prevention_strategies": guidance["prevention"],
            "investigation_checklist": [
                {"step": step, "completed": False} for step in guidance["checklist"]
            ],
        }

    def _try_llm_analysis(
        self,
        incident: SecurityIncident,
        verified_facts: Dict[str, Any],
        model_inferences: Dict[str, Any],
        evidence_lines: List[str],
    ) -> Optional[Dict[str, Any]]:
        settings = get_settings()
        if not settings.LLM_API_KEY:
            return None

        system_prompt = (
            "You are a senior SOC cybersecurity analyst. Generate a strictly evidence-grounded JSON incident report. "
            "NEVER invent IP addresses, ports, hostnames, CVE numbers, or log entries not present in verified_facts or model_inferences. "
            "Clearly distinguish observed network telemetry facts from ML model predictions. "
            "Return valid JSON with exact keys: incident_summary (string), threat_classification (string), "
            "risk_assessment (string), detection_evidence (list of strings), possible_impact (string), "
            "recommended_response (list of strings), prevention_strategies (list of strings), "
            "investigation_checklist (list of strings)."
        )
        user_payload = {
            "verified_facts": verified_facts,
            "model_inferences": model_inferences,
            "initial_evidence": evidence_lines,
        }

        url = f"{settings.LLM_BASE_URL.rstrip('/')}/chat/completions"
        try:
            response = httpx.post(
                url,
                headers={"Authorization": f"Bearer {settings.LLM_API_KEY}"},
                json={
                    "model": settings.LLM_MODEL,
                    "temperature": 0.1,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": json.dumps(user_payload)},
                    ],
                },
                timeout=20.0,
            )
            response.raise_for_status()
            content = response.json()["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            checklist = [
                {"step": str(item), "completed": False}
                for item in parsed.get("investigation_checklist", [])
            ]
            return {
                "analysis_source": "llm",
                "llm_model": settings.LLM_MODEL,
                "incident_summary": str(parsed["incident_summary"]),
                "threat_classification": str(parsed["threat_classification"]),
                "risk_assessment": str(parsed["risk_assessment"]),
                "detection_evidence": [str(x) for x in parsed.get("detection_evidence", evidence_lines)],
                "possible_impact": str(parsed["possible_impact"]),
                "recommended_response": [str(x) for x in parsed.get("recommended_response", [])],
                "prevention_strategies": [str(x) for x in parsed.get("prevention_strategies", [])],
                "investigation_checklist": checklist,
            }
        except Exception as exc:
            logger.warning("LLM analysis failed (%s); falling back to deterministic evidence analyzer", exc)
            return None

    def generate_or_refresh_analysis(
        self,
        db: Session,
        incident_id: int,
        actor: User,
        force_regenerate: bool = False,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> IncidentAnalysis:
        incident = incident_service.get_incident(db, incident_id)
        existing = self._repo.get_analysis_by_incident(db, incident_id)
        if existing is not None and not force_regenerate:
            return existing

        verified_facts, model_inferences, evidence_lines = self._collect_evidence(incident)
        report = self._try_llm_analysis(incident, verified_facts, model_inferences, evidence_lines)
        if report is None:
            report = self._build_deterministic_report(incident, verified_facts, model_inferences, evidence_lines)

        if existing is None:
            analysis = IncidentAnalysis(
                incident_id=incident.id,
                verified_facts=verified_facts,
                model_inferences=model_inferences,
                generated_at=utc_now(),
                **report,
            )
            db.add(analysis)
        else:
            for key, value in report.items():
                setattr(existing, key, value)
            existing.verified_facts = verified_facts
            existing.model_inferences = model_inferences
            existing.generated_at = utc_now()
            analysis = existing

        audit_service.record(
            db,
            action="incident.ai_analysis",
            resource_type="incident_analysis",
            resource_id=str(incident.id),
            actor=actor,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"source": report["analysis_source"], "model": report["llm_model"]},
        )
        db.commit()
        db.refresh(analysis)
        return analysis

    def toggle_checklist_step(
        self,
        db: Session,
        incident_id: int,
        payload: ChecklistToggleRequest,
        actor: User,
    ) -> IncidentAnalysis:
        analysis = self._repo.get_analysis_by_incident(db, incident_id)
        if analysis is None:
            analysis = self.generate_or_refresh_analysis(db, incident_id, actor=actor)

        checklist = [dict(item) for item in analysis.investigation_checklist]
        if 0 <= payload.step_index < len(checklist):
            checklist[payload.step_index]["completed"] = payload.completed
            analysis.investigation_checklist = checklist
            db.commit()
            db.refresh(analysis)
        return analysis


ai_analysis_service = AIAnalysisService()
