import sys
from datetime import datetime
from pathlib import Path
from threading import Lock
from typing import Any, Dict, List, Optional

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.models.base import utc_now
from app.models.network import ModelVersion
from app.repositories.traffic_repo import ModelVersionRepository

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ml.inference.predictor import PredictionResult, SecurityMLPredictor  # noqa: E402
from ml.preprocessing.features import ALL_MODEL_FEATURES  # noqa: E402
from ml.training.train import train_and_evaluate  # noqa: E402

logger = get_logger("app.ml_service")


class MLService:
    """Manages serialized ML models, database ModelVersion registration, and inference."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._predictor: Optional[SecurityMLPredictor] = None
        self._repo = ModelVersionRepository()

    def _artifacts_dir(self) -> Path:
        configured = Path(get_settings().ML_MODEL_DIR)
        return configured if configured.is_absolute() else (REPO_ROOT / configured)

    def _ensure_artifacts_exist(self, artifacts_dir: Path) -> None:
        required = [
            artifacts_dir / "preprocessor.joblib",
            artifacts_dir / "random_forest_classifier.joblib",
            artifacts_dir / "isolation_forest.joblib",
        ]
        if not all(path.exists() for path in required):
            logger.info("ML artifacts not found in %s; running initial training pipeline.", artifacts_dir)
            train_and_evaluate(output_dir=artifacts_dir)

    def get_predictor(self, force_reload: bool = False) -> SecurityMLPredictor:
        with self._lock:
            if self._predictor is None or force_reload:
                artifacts_dir = self._artifacts_dir()
                self._ensure_artifacts_exist(artifacts_dir)
                self._predictor = SecurityMLPredictor(artifacts_dir)
                logger.info("Loaded ML predictor version %s from %s", self._predictor.version, artifacts_dir)
            return self._predictor

    def sync_model_versions(self, db: Session, force_reload: bool = False) -> ModelVersion:
        """Ensure active Random Forest and Isolation Forest ModelVersion records exist in DB."""
        predictor = self.get_predictor(force_reload=force_reload)
        version = predictor.version
        metadata = predictor.metadata
        trained_at_raw = metadata.get("trained_at")
        trained_at = datetime.fromisoformat(trained_at_raw) if trained_at_raw else utc_now()

        rf_metrics = metadata.get("models", {}).get("random_forest", {})
        iso_metrics = metadata.get("models", {}).get("isolation_forest", {})
        comparison = metadata.get("model_comparison", [])
        if comparison:
            rf_metrics = {**rf_metrics, "model_comparison": comparison}

        artifacts_dir = self._artifacts_dir()
        rf_record = self._upsert_model_record(
            db=db,
            name="network-attack-classifier",
            version=version,
            model_type="random_forest",
            algorithm="RandomForestClassifier",
            artifact_path=str(artifacts_dir / "random_forest_classifier.joblib"),
            metrics=rf_metrics,
            trained_at=trained_at,
        )
        self._upsert_model_record(
            db=db,
            name="network-anomaly-detector",
            version=version,
            model_type="isolation_forest",
            algorithm="IsolationForest",
            artifact_path=str(artifacts_dir / "isolation_forest.joblib"),
            metrics=iso_metrics,
            trained_at=trained_at,
        )
        db.commit()
        return rf_record

    def _upsert_model_record(
        self,
        db: Session,
        name: str,
        version: str,
        model_type: str,
        algorithm: str,
        artifact_path: str,
        metrics: Dict[str, Any],
        trained_at: datetime,
    ) -> ModelVersion:
        existing = self._repo.get_by_name_version(db, name=name, version=version)
        db.execute(
            update(ModelVersion)
            .where(ModelVersion.model_type == model_type)
            .values(is_active=False)
        )
        if existing is not None:
            existing.metrics = metrics
            existing.artifact_path = artifact_path
            existing.feature_columns = ALL_MODEL_FEATURES
            existing.is_active = True
            existing.trained_at = trained_at
            return existing

        record = ModelVersion(
            name=name,
            version=version,
            model_type=model_type,
            algorithm=algorithm,
            artifact_path=artifact_path,
            metrics=metrics,
            feature_columns=ALL_MODEL_FEATURES,
            is_active=True,
            trained_at=trained_at,
        )
        db.add(record)
        db.flush()
        return record

    def predict_events(self, db: Session, event_dicts: List[Dict[str, Any]]) -> tuple[List[PredictionResult], int]:
        predictor = self.get_predictor()
        active_model = self._repo.get_active_by_type(db, "random_forest")
        if active_model is None:
            active_model = self.sync_model_versions(db)
        results = predictor.predict_batch(event_dicts)
        return results, active_model.id


ml_service = MLService()
