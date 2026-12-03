# ML Security Engine — Model Evaluation Report

- **Model Version:** `1.0.0`
- **Trained At (UTC):** `2026-12-03T13:05:12.929592+00:00`
- **Dataset Type:** `canonical` (`3600` cleaned rows: 2880 train / 720 test)

## 1. Model Comparison (Multi-Class Attack Classification)

| Model | Accuracy | Weighted Precision | Weighted Recall | Weighted F1 |
| --- | ---: | ---: | ---: | ---: |
| Random Forest (Selected) | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Decision Tree (Baseline) | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Logistic Regression (Baseline) | 1.0000 | 1.0000 | 1.0000 | 1.0000 |

## 2. Isolation Forest (Unsupervised Anomaly Detection)

- **Attack Anomaly Recall:** `0.9600`
- **Normal False Alarm Rate:** `0.0833`
- **Binary Precision / Recall / F1:** `0.9829` / `0.9600` / `0.9713`

## 3. Random Forest Confusion Matrix

Labels order: `['Normal', 'DoS', 'DDoS', 'Port Scanning', 'Brute Force', 'Suspicious Traffic']`

```json
[
  [
    120,
    0,
    0,
    0,
    0,
    0
  ],
  [
    0,
    120,
    0,
    0,
    0,
    0
  ],
  [
    0,
    0,
    120,
    0,
    0,
    0
  ],
  [
    0,
    0,
    0,
    120,
    0,
    0
  ],
  [
    0,
    0,
    0,
    0,
    120,
    0
  ],
  [
    0,
    0,
    0,
    0,
    0,
    120
  ]
]
```

## 4. Top 10 Feature Importances

- `bytes_per_packet`: `0.1226`
- `log_byte_count`: `0.1067`
- `byte_count`: `0.1011`
- `packet_count`: `0.0908`
- `fin_flag`: `0.0818`
- `log_packet_count`: `0.0639`
- `is_auth_port`: `0.0635`
- `duration_ms`: `0.0526`
- `bytes_per_second`: `0.0512`
- `rst_flag`: `0.0456`
