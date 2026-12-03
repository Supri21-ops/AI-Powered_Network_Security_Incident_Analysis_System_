import json
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd


def _random_ip(rng: np.random.Generator, subnet_prefix: str) -> str:
    return f"{subnet_prefix}.{int(rng.integers(2, 250))}"


def generate_synthetic_flows(rows_per_class: int = 600, seed: int = 42) -> pd.DataFrame:
    """
    Generate realistic labeled network flow records aligned with CIC-IDS2017 / UNSW-NB15
    profiles across Normal, DoS, DDoS, Port Scanning, Brute Force, and Suspicious Traffic.
    """
    rng = np.random.default_rng(seed)
    records: List[Dict[str, Any]] = []

    # 1. Normal enterprise traffic (HTTP/HTTPS, DNS, SSH admin, internal services)
    for _ in range(rows_per_class):
        proto = rng.choice(["HTTPS", "HTTP", "DNS", "TCP", "SSH"], p=[0.42, 0.22, 0.16, 0.14, 0.06])
        dst_port = {"HTTPS": 443, "HTTP": 80, "DNS": 53, "SSH": 22, "TCP": int(rng.choice([443, 8443, 5432, 3306]))}[proto]
        packets = int(rng.integers(6, 45))
        bytes_per_pkt = float(rng.normal(620, 180))
        byte_count = max(128, int(packets * max(64, bytes_per_pkt)))
        duration_ms = float(rng.uniform(45.0, 2400.0))
        flags = "ACK,PSH" if proto in {"HTTPS", "HTTP", "TCP", "SSH"} else ""
        records.append(
            {
                "source_ip": _random_ip(rng, "10.0.1"),
                "destination_ip": _random_ip(rng, "10.0.20"),
                "source_port": int(rng.integers(32768, 61000)),
                "destination_port": dst_port,
                "protocol": proto,
                "packet_count": packets,
                "byte_count": byte_count,
                "duration_ms": round(duration_ms, 2),
                "tcp_flags": flags,
                "label": "Normal",
            }
        )

    # 2. DoS (single-source SYN flood / slowloris / high-rate single target)
    for _ in range(rows_per_class):
        is_slowloris = bool(rng.random() < 0.25)
        if is_slowloris:
            packets = int(rng.integers(15, 60))
            byte_count = int(packets * rng.integers(55, 110))
            duration_ms = float(rng.uniform(4000.0, 15000.0))
            flags = "SYN,ACK"
        else:
            packets = int(rng.integers(300, 2400))
            byte_count = int(packets * rng.integers(48, 96))
            duration_ms = float(rng.uniform(15.0, 350.0))
            flags = "SYN"
        records.append(
            {
                "source_ip": _random_ip(rng, "198.51.100"),
                "destination_ip": "10.0.20.10",
                "source_port": int(rng.integers(1024, 65000)),
                "destination_port": int(rng.choice([80, 443, 8080])),
                "protocol": "TCP",
                "packet_count": packets,
                "byte_count": byte_count,
                "duration_ms": round(duration_ms, 2),
                "tcp_flags": flags,
                "label": "DoS",
            }
        )

    # 3. DDoS (volumetric multi-source UDP/TCP/ICMP flood)
    for _ in range(rows_per_class):
        proto = rng.choice(["UDP", "TCP", "ICMP"], p=[0.45, 0.4, 0.15])
        packets = int(rng.integers(1500, 9500))
        byte_count = int(packets * rng.integers(500, 1350))
        duration_ms = float(rng.uniform(10.0, 220.0))
        flags = "SYN,RST" if proto == "TCP" else ""
        records.append(
            {
                "source_ip": _random_ip(rng, f"203.0.{int(rng.integers(1, 250))}"),
                "destination_ip": "10.0.20.10",
                "source_port": int(rng.integers(1024, 65000)),
                "destination_port": 0 if proto == "ICMP" else int(rng.choice([80, 443, 53])),
                "protocol": proto,
                "packet_count": packets,
                "byte_count": byte_count,
                "duration_ms": round(duration_ms, 2),
                "tcp_flags": flags,
                "label": "DDoS",
            }
        )

    # 4. Port Scanning (tiny packet bursts, SYN/RST across arbitrary ports)
    for _ in range(rows_per_class):
        packets = int(rng.integers(1, 4))
        byte_count = int(packets * rng.integers(40, 74))
        duration_ms = float(rng.uniform(0.4, 18.0))
        flags = rng.choice(["SYN", "SYN,RST", "FIN,RST"])
        records.append(
            {
                "source_ip": _random_ip(rng, "192.0.2"),
                "destination_ip": _random_ip(rng, "10.0.20"),
                "source_port": int(rng.integers(40000, 65000)),
                "destination_port": int(rng.integers(1, 10000)),
                "protocol": "TCP",
                "packet_count": packets,
                "byte_count": byte_count,
                "duration_ms": round(duration_ms, 2),
                "tcp_flags": flags,
                "label": "Port Scanning",
            }
        )

    # 5. Brute Force (repeated small-to-medium flows targeting auth ports 22, 21, 3389, 445)
    for _ in range(rows_per_class):
        dst_port = int(rng.choice([22, 21, 3389, 445, 5900], p=[0.45, 0.15, 0.2, 0.12, 0.08]))
        proto = "SSH" if dst_port == 22 else "TCP"
        packets = int(rng.integers(12, 42))
        byte_count = int(packets * rng.integers(95, 190))
        duration_ms = float(rng.uniform(120.0, 950.0))
        records.append(
            {
                "source_ip": _random_ip(rng, "185.220.101"),
                "destination_ip": _random_ip(rng, "10.0.20"),
                "source_port": int(rng.integers(35000, 62000)),
                "destination_port": dst_port,
                "protocol": proto,
                "packet_count": packets,
                "byte_count": byte_count,
                "duration_ms": round(duration_ms, 2),
                "tcp_flags": "SYN,ACK,PSH,RST",
                "label": "Brute Force",
            }
        )

    # 6. Suspicious Traffic (C2 beaconing, data exfiltration on non-standard ports)
    for _ in range(rows_per_class):
        is_exfil = bool(rng.random() < 0.5)
        if is_exfil:
            packets = int(rng.integers(120, 480))
            byte_count = int(packets * rng.integers(1100, 1460))
            duration_ms = float(rng.uniform(1200.0, 6500.0))
            dst_port = int(rng.choice([4444, 8443, 9001, 1337, 6667]))
        else:
            packets = int(rng.integers(5, 18))
            byte_count = int(packets * rng.integers(240, 480))
            duration_ms = float(rng.uniform(2500.0, 9000.0))
            dst_port = int(rng.choice([4444, 5555, 8081, 9050]))
        records.append(
            {
                "source_ip": _random_ip(rng, "10.0.5"),
                "destination_ip": _random_ip(rng, "45.155.205"),
                "source_port": int(rng.integers(45000, 64000)),
                "destination_port": dst_port,
                "protocol": rng.choice(["TCP", "UDP", "OTHER"], p=[0.6, 0.25, 0.15]),
                "packet_count": packets,
                "byte_count": byte_count,
                "duration_ms": round(duration_ms, 2),
                "tcp_flags": "ACK,PSH,FIN",
                "label": "Suspicious Traffic",
            }
        )

    df = pd.DataFrame(records).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df


def save_sample_datasets(output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    df = generate_synthetic_flows(rows_per_class=600, seed=42)
    csv_path = output_dir / "sample_network_traffic.csv"
    df.to_csv(csv_path, index=False)

    # Save 12 curated sample JSON events (2 per category) for API/smoke testing
    sample_events: List[Dict[str, Any]] = []
    for label in df["label"].unique():
        subset = df[df["label"] == label].head(2)
        for _, row in subset.iterrows():
            sample_events.append(
                {
                    "source_ip": str(row["source_ip"]),
                    "destination_ip": str(row["destination_ip"]),
                    "source_port": int(row["source_port"]),
                    "destination_port": int(row["destination_port"]),
                    "protocol": str(row["protocol"]),
                    "packet_count": int(row["packet_count"]),
                    "byte_count": int(row["byte_count"]),
                    "duration_ms": float(row["duration_ms"]),
                    "tcp_flags": str(row["tcp_flags"]),
                    "expected_label": str(row["label"]),
                }
            )
    (output_dir / "sample_events.json").write_text(json.dumps(sample_events, indent=2), encoding="utf-8")
    return csv_path


if __name__ == "__main__":
    path = save_sample_datasets(Path(__file__).resolve().parent)
    print(f"Generated sample dataset at {path}")
