import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np

from ml.preprocessing.features import engineer_features_from_records


@dataclass
class PredictionResult:
    is_malicious: bool
    attack_category: str
    confidence_score: float
    anomaly_score: float
    is_anomaly: bool
    severity: str
    feature_importance: Dict[str, float]


def compute_severity(
    attack_category: str,
    confidence_score: float,
    is_anomaly: bool,
    anomaly_score: float,
) -> str:
    """Determine incident severity from predicted category, confidence, and anomaly strength."""
    if attack_category == "Normal":
        if is_anomaly and anomaly_score >= 0.72:
            return "Medium"
        return "Low"

    if attack_category in {"DDoS", "DoS"}:
        if confidence_score >= 0.85 or (confidence_score >= 0.70 and is_anomaly):
            return "Critical"
        if confidence_score >= 0.65:
            return "High"
        return "Medium"

    if attack_category in {"Brute Force", "Suspicious Traffic"}:
        if confidence_score >= 0.88 and is_anomaly:
            return "Critical"
        if confidence_score >= 0.65:
            return "High"
        return "Medium"

    # Port Scanning or lower-confidence threats
    if confidence_score >= 0.85 and is_anomaly:
        return "High"
    return "Medium"


class SecurityMLPredictor:
    """Thread-safe inference wrapper around serialized Scikit-learn security models."""

    def __init__(self, artifacts_dir: Path) -> None:
        self.artifacts_dir = artifacts_dir
        self.preprocessor = joblib.load(artifacts_dir / "preprocessor.joblib")
        self.classifier = joblib.load(artifacts_dir / "random_forest_classifier.joblib")
        self.anomaly_detector = joblib.load(artifacts_dir / "isolation_forest.joblib")

        metrics_path = artifacts_dir / "evaluation_metrics.json"
        self.metadata: Dict[str, Any] = (
            json.loads(metrics_path.read_text(encoding="utf-8"))
            if metrics_path.exists()
            else {}
        )
        self._feature_names = [
            name.replace("num__", "").replace("cat__", "")
            for name in self.preprocessor.get_feature_names_out()
        ]
        self._top_global_importance = self._build_global_importance()

    def _build_global_importance(self) -> Dict[str, float]:
        importances = getattr(self.classifier, "feature_importances_", None)
        if importances is None:
            return {}
        pairs = sorted(
            zip(self._feature_names, importances),
            key=lambda item: item[1],
            reverse=True,
        )[:6]
        return {name: round(float(score), 4) for name, score in pairs}

    @property
    def version(self) -> str:
        return str(self.metadata.get("version", "1.0.0"))

    def predict_batch(self, events: List[Dict[str, Any]]) -> List[PredictionResult]:
        if not events:
            return []

        engineered_df = engineer_features_from_records(events)
        transformed = self.preprocessor.transform(engineered_df)

        classes = list(self.classifier.classes_)
        probabilities = self.classifier.predict_proba(transformed)
        iso_preds = self.anomaly_detector.predict(transformed)
        iso_decisions = self.anomaly_detector.decision_function(transformed)

        results: List[PredictionResult] = []
        for idx in range(len(events)):
            prob_row = probabilities[idx]
            best_idx = int(np.argmax(prob_row))
            attack_category = str(classes[best_idx])
            confidence = round(float(prob_row[best_idx]), 4)

            is_anomaly = bool(iso_preds[idx] == -1)
            # Map IsolationForest decision_function (~[-0.35, +0.25]) to [0.0, 1.0] anomaly risk
            raw_decision = float(iso_decisions[idx])
            anomaly_score = round(float(np.clip(0.5 - raw_decision * 1.5, 0.0, 1.0)), 4)

            is_malicious = attack_category != "Normal" or (is_anomaly and anomaly_score >= 0.72)
            severity = compute_severity(attack_category, confidence, is_anomaly, anomaly_score)

            results.append(
                PredictionResult(
                    is_malicious=is_malicious,
                    attack_category=attack_category,
                    confidence_score=confidence,
                    anomaly_score=anomaly_score,
                    is_anomaly=is_anomaly,
                    severity=severity,
                    feature_importance=self._top_global_importance,
                )
            )
        return results

    def predict_single(self, event: Dict[str, Any]) -> PredictionResult:
        return self.predict_batch([event])[0]
