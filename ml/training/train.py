import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier

from ml.datasets.loader import DatasetType, load_dataset
from ml.datasets.sample_generator import save_sample_datasets
from ml.preprocessing.features import (
    ATTACK_CATEGORIES,
    ALL_MODEL_FEATURES,
    build_preprocessor,
    clean_training_dataframe,
    engineer_features,
)


def _evaluate_classifier(y_true: np.ndarray, y_pred: np.ndarray, labels: List[str]) -> Dict[str, Any]:
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision_weighted": round(float(precision_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "recall_weighted": round(float(recall_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "f1_weighted": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "precision_macro": round(float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "confusion_matrix": {
            "labels": labels,
            "matrix": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
        },
        "per_class": classification_report(
            y_true,
            y_pred,
            labels=labels,
            output_dict=True,
            zero_division=0,
        ),
    }


def train_and_evaluate(
    dataset_path: Path | None = None,
    dataset_type: DatasetType = "canonical",
    output_dir: Path | None = None,
    version: str = "1.0.0",
) -> Dict[str, Any]:
    """Run end-to-end preprocessing, training, evaluation, comparison, and serialization."""
    repo_root = Path(__file__).resolve().parents[2]
    if dataset_path is None:
        dataset_path = save_sample_datasets(repo_root / "ml" / "datasets")
    if output_dir is None:
        output_dir = repo_root / "ml" / "artifacts"
    output_dir.mkdir(parents=True, exist_ok=True)

    raw_df = load_dataset(dataset_path, dataset_type=dataset_type)
    clean_df = clean_training_dataframe(raw_df)

    X_engineered = engineer_features(clean_df)
    y = clean_df["label"].values

    X_train_df, X_test_df, y_train, y_test = train_test_split(
        X_engineered,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y,
    )

    preprocessor = build_preprocessor()
    X_train = preprocessor.fit_transform(X_train_df)
    X_test = preprocessor.transform(X_test_df)

    feature_names = list(preprocessor.get_feature_names_out())
    labels = [lbl for lbl in ATTACK_CATEGORIES if lbl in set(y)]

    # 1. Primary Model: Random Forest Classifier
    rf_model = RandomForestClassifier(
        n_estimators=150,
        max_depth=18,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    rf_model.fit(X_train, y_train)
    rf_preds = rf_model.predict(X_test)
    rf_metrics = _evaluate_classifier(y_test, rf_preds, labels)

    # 2. Comparison Models: Decision Tree & Logistic Regression
    dt_model = DecisionTreeClassifier(max_depth=12, random_state=42)
    dt_model.fit(X_train, y_train)
    dt_metrics = _evaluate_classifier(y_test, dt_model.predict(X_test), labels)

    lr_model = LogisticRegression(max_iter=1000, random_state=42)
    lr_model.fit(X_train, y_train)
    lr_metrics = _evaluate_classifier(y_test, lr_model.predict(X_test), labels)

    # 3. Unsupervised Anomaly Detection: Isolation Forest trained on Normal traffic
    normal_mask_train = y_train == "Normal"
    X_train_normal = X_train[normal_mask_train] if np.any(normal_mask_train) else X_train
    iso_model = IsolationForest(
        n_estimators=150,
        contamination=0.05,
        random_state=42,
        n_jobs=-1,
    )
    iso_model.fit(X_train_normal)

    iso_raw_preds = iso_model.predict(X_test)  # -1 = anomaly, 1 = normal
    iso_is_anomaly = iso_raw_preds == -1
    y_test_malicious = y_test != "Normal"
    anomaly_recall_on_attacks = float(
        np.mean(iso_is_anomaly[y_test_malicious]) if np.any(y_test_malicious) else 0.0
    )
    false_alarm_rate_on_normal = float(
        np.mean(iso_is_anomaly[~y_test_malicious]) if np.any(~y_test_malicious) else 0.0
    )
    anomaly_precision = round(
        float(precision_score(y_test_malicious, iso_is_anomaly, zero_division=0)), 4
    )
    anomaly_recall = round(
        float(recall_score(y_test_malicious, iso_is_anomaly, zero_division=0)), 4
    )
    anomaly_f1 = round(
        float(f1_score(y_test_malicious, iso_is_anomaly, zero_division=0)), 4
    )

    # Top feature importances from Random Forest
    importances = sorted(
        (
            {"feature": name.replace("num__", "").replace("cat__", ""), "importance": round(float(score), 4)}
            for name, score in zip(feature_names, rf_model.feature_importances_)
        ),
        key=lambda item: item["importance"],
        reverse=True,
    )

    trained_at = datetime.now(timezone.utc).isoformat()
    evaluation_payload: Dict[str, Any] = {
        "version": version,
        "trained_at": trained_at,
        "dataset": {
            "path": str(dataset_path),
            "type": dataset_type,
            "total_rows": int(len(clean_df)),
            "train_rows": int(len(X_train_df)),
            "test_rows": int(len(X_test_df)),
            "features": ALL_MODEL_FEATURES,
        },
        "models": {
            "random_forest": {
                "algorithm": "RandomForestClassifier",
                **rf_metrics,
                "top_features": importances[:10],
            },
            "isolation_forest": {
                "algorithm": "IsolationForest",
                "contamination": 0.05,
                "attack_detection_rate": round(anomaly_recall_on_attacks, 4),
                "normal_false_alarm_rate": round(false_alarm_rate_on_normal, 4),
                "binary_precision": anomaly_precision,
                "binary_recall": anomaly_recall,
                "binary_f1": anomaly_f1,
            },
        },
        "model_comparison": [
            {
                "model": "Random Forest (Selected)",
                "accuracy": rf_metrics["accuracy"],
                "precision_weighted": rf_metrics["precision_weighted"],
                "recall_weighted": rf_metrics["recall_weighted"],
                "f1_weighted": rf_metrics["f1_weighted"],
            },
            {
                "model": "Decision Tree (Baseline)",
                "accuracy": dt_metrics["accuracy"],
                "precision_weighted": dt_metrics["precision_weighted"],
                "recall_weighted": dt_metrics["recall_weighted"],
                "f1_weighted": dt_metrics["f1_weighted"],
            },
            {
                "model": "Logistic Regression (Baseline)",
                "accuracy": lr_metrics["accuracy"],
                "precision_weighted": lr_metrics["precision_weighted"],
                "recall_weighted": lr_metrics["recall_weighted"],
                "f1_weighted": lr_metrics["f1_weighted"],
            },
        ],
    }

    # Serialize artifacts
    joblib.dump(preprocessor, output_dir / "preprocessor.joblib")
    joblib.dump(rf_model, output_dir / "random_forest_classifier.joblib")
    joblib.dump(iso_model, output_dir / "isolation_forest.joblib")
    (output_dir / "evaluation_metrics.json").write_text(
        json.dumps(evaluation_payload, indent=2),
        encoding="utf-8",
    )
    _write_markdown_report(output_dir / "evaluation_report.md", evaluation_payload)
    return evaluation_payload


def _write_markdown_report(report_path: Path, payload: Dict[str, Any]) -> None:
    rf = payload["models"]["random_forest"]
    iso = payload["models"]["isolation_forest"]
    lines = [
        "# ML Security Engine — Model Evaluation Report",
        "",
        f"- **Model Version:** `{payload['version']}`",
        f"- **Trained At (UTC):** `{payload['trained_at']}`",
        f"- **Dataset Type:** `{payload['dataset']['type']}` (`{payload['dataset']['total_rows']}` cleaned rows: {payload['dataset']['train_rows']} train / {payload['dataset']['test_rows']} test)",
        "",
        "## 1. Model Comparison (Multi-Class Attack Classification)",
        "",
        "| Model | Accuracy | Weighted Precision | Weighted Recall | Weighted F1 |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for row in payload["model_comparison"]:
        lines.append(
            f"| {row['model']} | {row['accuracy']:.4f} | {row['precision_weighted']:.4f} | "
            f"{row['recall_weighted']:.4f} | {row['f1_weighted']:.4f} |"
        )

    lines.extend(
        [
            "",
            "## 2. Isolation Forest (Unsupervised Anomaly Detection)",
            "",
            f"- **Attack Anomaly Recall:** `{iso['attack_detection_rate']:.4f}`",
            f"- **Normal False Alarm Rate:** `{iso['normal_false_alarm_rate']:.4f}`",
            f"- **Binary Precision / Recall / F1:** `{iso['binary_precision']:.4f}` / `{iso['binary_recall']:.4f}` / `{iso['binary_f1']:.4f}`",
            "",
            "## 3. Random Forest Confusion Matrix",
            "",
            f"Labels order: `{rf['confusion_matrix']['labels']}`",
            "",
            "```json",
            json.dumps(rf["confusion_matrix"]["matrix"], indent=2),
            "```",
            "",
            "## 4. Top 10 Feature Importances",
            "",
        ]
    )
    for feat in rf["top_features"]:
        lines.append(f"- `{feat['feature']}`: `{feat['importance']}`")

    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate network security ML models.")
    parser.add_argument("--dataset-path", type=Path, default=None)
    parser.add_argument("--dataset-type", choices=["canonical", "cicids2017", "unsw_nb15"], default="canonical")
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--version", type=str, default="1.0.0")
    args = parser.parse_args()

    result = train_and_evaluate(
        dataset_path=args.dataset_path,
        dataset_type=args.dataset_type,
        output_dir=args.output_dir,
        version=args.version,
    )
    rf = result["models"]["random_forest"]
    print(
        f"Training complete v{result['version']} | RF Accuracy={rf['accuracy']} "
        f"F1={rf['f1_weighted']} | Artifacts saved."
    )


if __name__ == "__main__":
    main()
