from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ml.datasets.loader import map_attack_label  # noqa: E402
from ml.inference.predictor import SecurityMLPredictor  # noqa: E402
from ml.training.train import train_and_evaluate  # noqa: E402


def test_dataset_label_mapping():
    assert map_attack_label("BENIGN", "cicids2017") == "Normal"
    assert map_attack_label("DoS Hulk", "cicids2017") == "DoS"
    assert map_attack_label("PortScan", "cicids2017") == "Port Scanning"
    assert map_attack_label("SSH-Patator", "cicids2017") == "Brute Force"
    assert map_attack_label("Reconnaissance", "unsw_nb15") == "Port Scanning"


def test_ml_training_and_inference(tmp_path):
    metrics = train_and_evaluate(output_dir=tmp_path, version="test-1.0.0")
    rf_metrics = metrics["models"]["random_forest"]
    assert rf_metrics["accuracy"] >= 0.90
    assert rf_metrics["f1_weighted"] >= 0.90
    assert (tmp_path / "random_forest_classifier.joblib").exists()
    assert (tmp_path / "isolation_forest.joblib").exists()
    assert (tmp_path / "evaluation_report.md").exists()

    predictor = SecurityMLPredictor(tmp_path)

    normal_pred = predictor.predict_single(
        {
            "source_port": 51422,
            "destination_port": 443,
            "protocol": "HTTPS",
            "packet_count": 18,
            "byte_count": 11200,
            "duration_ms": 480.0,
            "tcp_flags": "ACK,PSH",
        }
    )
    assert normal_pred.attack_category == "Normal"
    assert normal_pred.is_malicious is False

    ddos_pred = predictor.predict_single(
        {
            "source_port": 4120,
            "destination_port": 80,
            "protocol": "UDP",
            "packet_count": 6200,
            "byte_count": 5800000,
            "duration_ms": 45.0,
            "tcp_flags": "",
        }
    )
    assert ddos_pred.attack_category == "DDoS"
    assert ddos_pred.is_malicious is True
    assert ddos_pred.severity in {"High", "Critical"}
    assert 0.0 <= ddos_pred.confidence_score <= 1.0
