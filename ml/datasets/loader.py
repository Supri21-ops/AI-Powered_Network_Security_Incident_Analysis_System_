from pathlib import Path
from typing import Dict, Literal, Optional

import pandas as pd

DatasetType = Literal["canonical", "cicids2017", "unsw_nb15"]

CICIDS_LABEL_MAP: Dict[str, str] = {
    "BENIGN": "Normal",
    "NORMAL": "Normal",
    "DOS HULK": "DoS",
    "DOS GOLDENEYE": "DoS",
    "DOS SLOWLORIS": "DoS",
    "DOS SLOWHTTPTEST": "DoS",
    "HEARTBLEED": "DoS",
    "DDOS": "DDoS",
    "PORTSCAN": "Port Scanning",
    "FTP-PATATOR": "Brute Force",
    "SSH-PATATOR": "Brute Force",
    "WEB ATTACK - BRUTE FORCE": "Brute Force",
    "BOT": "Suspicious Traffic",
    "INFILTRATION": "Suspicious Traffic",
    "WEB ATTACK - XSS": "Suspicious Traffic",
    "WEB ATTACK - SQL INJECTION": "Suspicious Traffic",
}

UNSW_LABEL_MAP: Dict[str, str] = {
    "NORMAL": "Normal",
    "DOS": "DoS",
    "RECONNAISSANCE": "Port Scanning",
    "ANALYSIS": "Suspicious Traffic",
    "BACKDOOR": "Suspicious Traffic",
    "BACKDOORS": "Suspicious Traffic",
    "EXPLOITS": "Suspicious Traffic",
    "FUZZERS": "Suspicious Traffic",
    "GENERIC": "Suspicious Traffic",
    "SHELLCODE": "Suspicious Traffic",
    "WORMS": "Suspicious Traffic",
}


def map_attack_label(raw_label: object, dataset_type: DatasetType = "canonical") -> str:
    """Normalize public dataset labels into canonical platform attack categories."""
    if raw_label is None:
        return "Suspicious Traffic"
    text = str(raw_label).strip()
    upper = text.upper()

    if dataset_type == "cicids2017":
        return CICIDS_LABEL_MAP.get(upper, "Suspicious Traffic" if upper != "BENIGN" else "Normal")
    if dataset_type == "unsw_nb15":
        return UNSW_LABEL_MAP.get(upper, "Suspicious Traffic" if upper not in {"0", "NORMAL"} else "Normal")

    canonical_map = {
        "NORMAL": "Normal",
        "BENIGN": "Normal",
        "DOS": "DoS",
        "DDOS": "DDoS",
        "PORT SCANNING": "Port Scanning",
        "PORTSCAN": "Port Scanning",
        "BRUTE FORCE": "Brute Force",
        "SUSPICIOUS TRAFFIC": "Suspicious Traffic",
    }
    return canonical_map.get(upper, "Suspicious Traffic")


def load_dataset(
    dataset_path: Path,
    dataset_type: DatasetType = "canonical",
    max_rows: Optional[int] = None,
) -> pd.DataFrame:
    """Load canonical, CIC-IDS2017, or UNSW-NB15 CSV data into standardized columns."""
    df = pd.read_csv(dataset_path, nrows=max_rows)
    df.columns = [col.strip() for col in df.columns]

    if dataset_type == "canonical":
        if "label" not in df.columns and "attack_category" in df.columns:
            df["label"] = df["attack_category"]
        df["label"] = df["label"].apply(lambda v: map_attack_label(v, "canonical"))
        return df

    if dataset_type == "cicids2017":
        standardized = pd.DataFrame(
            {
                "source_port": df.get("Source Port", 0),
                "destination_port": df.get("Destination Port", 0),
                "protocol": df.get("Protocol", "TCP"),
                "packet_count": (
                    pd.to_numeric(df.get("Total Fwd Packets", 1), errors="coerce").fillna(1)
                    + pd.to_numeric(df.get("Total Backward Packets", 0), errors="coerce").fillna(0)
                ),
                "byte_count": (
                    pd.to_numeric(df.get("Total Length of Fwd Packets", 64), errors="coerce").fillna(64)
                    + pd.to_numeric(df.get("Total Length of Bwd Packets", 0), errors="coerce").fillna(0)
                ),
                "duration_ms": pd.to_numeric(df.get("Flow Duration", 1000), errors="coerce").fillna(1000) / 1000.0,
                "tcp_flags": _extract_cicids_flags(df),
                "label": df["Label"].apply(lambda v: map_attack_label(v, "cicids2017")),
            }
        )
        return standardized

    # UNSW-NB15 mapping
    attack_col = df["attack_cat"] if "attack_cat" in df.columns else df.get("label", "Normal")
    standardized = pd.DataFrame(
        {
            "source_port": df.get("sport", 0),
            "destination_port": df.get("dsport", 0),
            "protocol": df.get("proto", "TCP"),
            "packet_count": (
                pd.to_numeric(df.get("spkts", 1), errors="coerce").fillna(1)
                + pd.to_numeric(df.get("dpkts", 0), errors="coerce").fillna(0)
            ),
            "byte_count": (
                pd.to_numeric(df.get("sbytes", 64), errors="coerce").fillna(64)
                + pd.to_numeric(df.get("dbytes", 0), errors="coerce").fillna(0)
            ),
            "duration_ms": pd.to_numeric(df.get("dur", 0.01), errors="coerce").fillna(0.01) * 1000.0,
            "tcp_flags": df.get("state", "ACK"),
            "label": attack_col.apply(lambda v: map_attack_label(v, "unsw_nb15")),
        }
    )
    return standardized


def _extract_cicids_flags(df: pd.DataFrame) -> pd.Series:
    flags = []
    syn = pd.to_numeric(df.get("SYN Flag Count", 0), errors="coerce").fillna(0)
    ack = pd.to_numeric(df.get("ACK Flag Count", 0), errors="coerce").fillna(0)
    rst = pd.to_numeric(df.get("RST Flag Count", 0), errors="coerce").fillna(0)
    fin = pd.to_numeric(df.get("FIN Flag Count", 0), errors="coerce").fillna(0)
    psh = pd.to_numeric(df.get("PSH Flag Count", 0), errors="coerce").fillna(0)
    for s, a, r, f, p in zip(syn, ack, rst, fin, psh):
        parts = []
        if s > 0:
            parts.append("SYN")
        if a > 0:
            parts.append("ACK")
        if r > 0:
            parts.append("RST")
        if f > 0:
            parts.append("FIN")
        if p > 0:
            parts.append("PSH")
        flags.append(",".join(parts) if parts else "ACK")
    return pd.Series(flags, index=df.index)
