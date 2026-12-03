from typing import Any, Dict, Iterable, List

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

ATTACK_CATEGORIES: List[str] = [
    "Normal",
    "DoS",
    "DDoS",
    "Port Scanning",
    "Brute Force",
    "Suspicious Traffic",
]

AUTH_PORTS = {21, 22, 23, 25, 110, 143, 389, 445, 3389, 5900}
WEB_PORTS = {80, 443, 8000, 8080, 8443}
KNOWN_PROTOCOLS = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS", "SSH", "OTHER"]

NUMERIC_FEATURES: List[str] = [
    "source_port",
    "destination_port",
    "packet_count",
    "byte_count",
    "duration_ms",
    "bytes_per_packet",
    "packets_per_second",
    "bytes_per_second",
    "log_byte_count",
    "log_packet_count",
    "is_privileged_port",
    "is_auth_port",
    "is_web_port",
    "syn_flag",
    "ack_flag",
    "rst_flag",
    "fin_flag",
    "psh_flag",
]

CATEGORICAL_FEATURES: List[str] = ["protocol_norm"]
ALL_MODEL_FEATURES: List[str] = NUMERIC_FEATURES + CATEGORICAL_FEATURES


def normalize_protocol(protocol: Any) -> str:
    if protocol is None or (isinstance(protocol, float) and np.isnan(protocol)):
        return "OTHER"
    val = str(protocol).strip().upper()
    if val in KNOWN_PROTOCOLS:
        return val
    if val == "6":
        return "TCP"
    if val == "17":
        return "UDP"
    if val == "1":
        return "ICMP"
    return "OTHER"


def _has_flag(flags_value: Any, token: str) -> int:
    if flags_value is None or (isinstance(flags_value, float) and np.isnan(flags_value)):
        return 0
    return 1 if token in str(flags_value).upper() else 0


def engineer_features_from_records(records: Iterable[Dict[str, Any]]) -> pd.DataFrame:
    """Transform raw network flow dictionaries into a cleaned, feature-engineered DataFrame."""
    df = pd.DataFrame(list(records))
    return engineer_features(df)


def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    """Clean raw network flow columns and compute derived security features."""
    work = df.copy()

    required_numeric_defaults = {
        "source_port": 0,
        "destination_port": 0,
        "packet_count": 1,
        "byte_count": 64,
        "duration_ms": 1.0,
    }
    for col, default_val in required_numeric_defaults.items():
        if col not in work.columns:
            work[col] = default_val
        work[col] = pd.to_numeric(work[col], errors="coerce").replace([np.inf, -np.inf], np.nan)
        work[col] = work[col].fillna(default_val)

    work["source_port"] = work["source_port"].clip(lower=0, upper=65535)
    work["destination_port"] = work["destination_port"].clip(lower=0, upper=65535)
    work["packet_count"] = work["packet_count"].clip(lower=1)
    work["byte_count"] = work["byte_count"].clip(lower=0)
    work["duration_ms"] = work["duration_ms"].clip(lower=0.1)

    if "protocol" not in work.columns:
        work["protocol"] = "TCP"
    work["protocol_norm"] = work["protocol"].apply(normalize_protocol)

    if "tcp_flags" not in work.columns:
        work["tcp_flags"] = ""
    work["tcp_flags"] = work["tcp_flags"].fillna("")

    duration_sec = (work["duration_ms"] / 1000.0).clip(lower=0.0001)
    work["bytes_per_packet"] = work["byte_count"] / work["packet_count"]
    work["packets_per_second"] = work["packet_count"] / duration_sec
    work["bytes_per_second"] = work["byte_count"] / duration_sec
    work["log_byte_count"] = np.log1p(work["byte_count"])
    work["log_packet_count"] = np.log1p(work["packet_count"])

    work["is_privileged_port"] = (work["destination_port"] < 1024).astype(int)
    work["is_auth_port"] = work["destination_port"].isin(AUTH_PORTS).astype(int)
    work["is_web_port"] = work["destination_port"].isin(WEB_PORTS).astype(int)

    for flag_name, token in (
        ("syn_flag", "SYN"),
        ("ack_flag", "ACK"),
        ("rst_flag", "RST"),
        ("fin_flag", "FIN"),
        ("psh_flag", "PSH"),
    ):
        work[flag_name] = work["tcp_flags"].apply(lambda v, t=token: _has_flag(v, t))

    return work[ALL_MODEL_FEATURES]


def clean_training_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Remove duplicates and sanitize numeric anomalies prior to training."""
    cleaned = df.replace([np.inf, -np.inf], np.nan).drop_duplicates().copy()
    if "label" in cleaned.columns:
        cleaned = cleaned[cleaned["label"].isin(ATTACK_CATEGORIES)]
    return cleaned.reset_index(drop=True)


def build_preprocessor() -> ColumnTransformer:
    """Create a Scikit-learn ColumnTransformer for numeric scaling and protocol encoding."""
    numeric_transformer = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )
    categorical_transformer = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="constant", fill_value="OTHER")),
            ("encoder", OneHotEncoder(categories=[KNOWN_PROTOCOLS], handle_unknown="ignore")),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("num", numeric_transformer, NUMERIC_FEATURES),
            ("cat", categorical_transformer, CATEGORICAL_FEATURES),
        ],
        remainder="drop",
    )
