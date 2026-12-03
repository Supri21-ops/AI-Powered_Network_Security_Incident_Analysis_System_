# AI-Powered Network Security Incident Analysis System

An enterprise-grade, full-stack cybersecurity platform that monitors network traffic, detects suspicious activity and cyberattacks using Machine Learning (**Random Forest** + **Isolation Forest**), correlates incidents through a structured SOC lifecycle, generates evidence-grounded AI incident reports, and streams real-time updates via **Socket.IO** and **WebSockets**.

---

## 1. System Architecture

```mermaid
flowchart LR
    UI["React + Vite + Tailwind + Recharts + Socket.IO Client"] -->|"REST (Axios + JWT)"| API["FastAPI Backend (/api/v1)"]
    UI <-->|"Socket.IO / WebSocket"| RT["RealtimeHub"]
    API --> AUTH["Auth & RBAC (JWT + bcrypt)"]
    API --> TRAFFIC["Traffic Ingestion & Simulator"]
    TRAFFIC --> ML["ML Engine (Random Forest + Isolation Forest)"]
    ML --> CORR["Incident Correlation & Lifecycle"]
    CORR --> AI["AI Incident Analyzer (LLM / Evidence Fallback)"]
    CORR --> RT
    API --> ANALYTICS["Analytics & PDF/CSV Reports"]
    API --> DB[("PostgreSQL / SQLite")]
    API --> REDIS[("Redis Cache & Rate Limiter")]
```

---

## 2. Database ER Diagram

```mermaid
erDiagram
    ROLES ||--o{ USERS : assigns
    USERS ||--o{ INCIDENT_ASSIGNMENTS : investigates
    USERS ||--o{ NOTIFICATIONS : receives
    USERS ||--o{ AUDIT_LOGS : generates
    NETWORK_EVENTS ||--o| THREAT_PREDICTIONS : evaluated_by
    MODEL_VERSIONS ||--o{ THREAT_PREDICTIONS : scores
    THREAT_PREDICTIONS ||--o{ SECURITY_INCIDENTS : escalates_to
    SECURITY_INCIDENTS ||--o{ INCIDENT_ASSIGNMENTS : tracks
    SECURITY_INCIDENTS ||--o| INCIDENT_ANALYSIS : explained_by
    SECURITY_INCIDENTS ||--o{ NOTIFICATIONS : triggers
```

---

## 3. Core Capabilities

- **Authentication & RBAC:** JWT access/refresh tokens, bcrypt password hashing, password recovery flow, and role enforcement (`Admin`, `Security Analyst`, `Viewer`).
- **ML Security Engine (`ml/`):**
  - Supports **CIC-IDS2017**, **UNSW-NB15**, and canonical flow CSVs (`ml/datasets/loader.py`).
  - Feature extraction, cleaning, normalization, and scaling (`ml/preprocessing/features.py`).
  - Multi-class attack classification (**Random Forest**: `Normal`, `DoS`, `DDoS`, `Port Scanning`, `Brute Force`, `Suspicious Traffic`) + unsupervised anomaly detection (**Isolation Forest**).
  - Evaluation metrics (Precision, Recall, F1-score, Confusion Matrix) saved to `ml/artifacts/evaluation_report.md`.
- **Traffic Ingestion & Simulation:** Single/batch REST ingestion with FastAPI `BackgroundTasks` inference plus non-privileged simulated traffic generation (`POST /api/v1/traffic/simulate`).
- **Incident Management & AI Analysis:** Automatic incident correlation, status lifecycle (`Open` → `Investigating` → `Contained` → `Resolved`), analyst assignment, investigation notes, interactive checklists, and 7-section evidence-grounded AI reports separating verified telemetry facts from ML inferences.
- **Analytics, Reporting & Real-Time Updates:** Live Socket.IO & WebSocket updates, date-filtered trend analytics, and downloadable CSV & PDF incident/analytics reports.

---

## 4. Project Structure

```text
├── backend/
│   ├── alembic/                  # Database migrations
│   ├── app/
│   │   ├── api/v1/               # Modular FastAPI routers (auth, users, traffic, threats, incidents, analytics, audit, ws)
│   │   ├── core/                 # Config, DB, security, logging, exceptions, Redis, rate limiting
│   │   ├── models/               # 10 normalized SQLAlchemy ORM tables
│   │   ├── repositories/         # Data access & pagination/filtering layer
│   │   ├── schemas/              # Pydantic request/response schemas
│   │   └── services/             # Business logic, ML inference, AI analyzer, PDF/CSV exports, Socket.IO hub
│   └── tests/                    # Pytest unit & API integration tests
├── ml/
│   ├── datasets/                 # CIC-IDS2017 / UNSW-NB15 loader & synthetic sample generator
│   ├── preprocessing/            # Cleaning, feature engineering, ColumnTransformer
│   ├── training/                 # Training, model comparison & evaluation script
│   ├── inference/                # SecurityMLPredictor
│   └── artifacts/                # Serialized .joblib models & evaluation reports
├── frontend/
│   └── src/                      # React + Vite + Tailwind + Recharts + Axios + Socket.IO Client
├── deploy/                       # Dockerfiles & Nginx reverse proxy config
├── docker-compose.yml            # Full PostgreSQL, Redis, FastAPI, and Nginx stack
└── .env.example                  # Environment variable template
```

---

## 5. Local Setup & Running Instructions

### A. Copy Environment Configuration
```bash
cp .env.example .env
```

### B. Train / Verify ML Models (Optional — pre-trained artifacts included in `ml/artifacts/`)
```bash
backend\.venv\Scripts\python.exe -m ml.training.train
```
To train on a real CIC-IDS2017 or UNSW-NB15 CSV:
```bash
backend\.venv\Scripts\python.exe -m ml.training.train --dataset-path path/to/dataset.csv --dataset-type cicids2017
```

### C. Backend Setup & Run
```powershell
cd backend
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```
- Swagger / OpenAPI docs: `http://127.0.0.1:8000/docs`
- Default Admin seeded from `.env`: username `admin`, password `ChangeMeAdmin123!`

### D. Frontend Setup & Run
```powershell
cd frontend
npm install
npm run dev
```
- Open `http://localhost:5173`

---

## 6. Running Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

Frontend production build check:
```powershell
cd frontend
npm run build
```

---

## 7. Docker Compose Deployment

```bash
docker compose up --build -d
```
- Frontend UI: `http://localhost:3000`
- Backend API / Swagger: `http://localhost:8000/docs`
- PostgreSQL: `localhost:5432`
- Redis: `localhost:6379`
