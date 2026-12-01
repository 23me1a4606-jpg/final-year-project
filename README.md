# RansomFed — Federated Ransomware Detection & CI/CD Supply Chain Security Platform

> **Enterprise-grade cybersecurity SOC dashboard** combining ransomware behavior detection, ML/DL classification, Federated Learning for collaborative threat intelligence sharing, and cloud-hosted CI/CD pipeline supply chain security monitoring.

![Python](https://img.shields.io/badge/Python-3.12%2B-blue) ![Flask](https://img.shields.io/badge/Flask-3.1-green) ![scikit-learn](https://img.shields.io/badge/scikit--learn-1.6-orange) ![License](https://img.shields.io/badge/License-MIT-purple)

---

## Features

| Module | Description |
|--------|-------------|
| **Main Dashboard** | 8 live KPI cards + 6 interactive Chart.js visualizations (Detection stats, Pie chart, Severity polar, Daily activity, FL performance, CI/CD risk) |
| **Ransomware Detection** | Upload any file → safe static analysis (SHA-256, Shannon entropy, suspicious API strings, PE header anomaly) → trained ML model classification (Benign / Suspicious / Ransomware) |
| **AI/ML Performance** | 5 trained models (Random Forest, Decision Tree, SVM, XGBoost, Neural Network) with Accuracy, Precision, Recall, F1 Score, Confusion Matrix. Retrain & switch active model |
| **Federated Learning** | 5 simulated organizations, genuine FedAvg aggregation, run training rounds, toggle clients, reset state. No raw data shared between partitions |
| **Threat Intelligence** | Share IOCs (hashes, threat names, severity), search & filter feed, collaborative cross-organization database |
| **CI/CD Pipeline Security** | 6-stage supply chain scan (Source → Dependencies → Build → Security Testing → Container → Deployment), scenario simulation, risk scoring |
| **Alerts & Notifications** | Critical/High/Medium/Low alerts with mark-read and delete. Auto-generated on ransomware detection and pipeline blocks |
| **Reports & Analytics** | Generate & download PDF/CSV reports for all modules (Ransomware, Threat Classification, FL, CI/CD, Overall Security) |
| **Authentication & RBAC** | Registration, login, logout, forgot/reset password, user profile, role-based access (admin / analyst / viewer) |
| **Settings** | Configure active model, entropy threshold, CI/CD block threshold, FL aggregation method |

---

## Technology Stack

| Layer | Technologies |
|-------|-------------|
| **Frontend** | HTML5, CSS3 (custom glassmorphism dark theme), Bootstrap 5.3, Chart.js 4.4, Bootstrap Icons |
| **Backend** | Python 3.12+, Flask 3.1, Flask-Login, Flask-SQLAlchemy, Werkzeug |
| **AI/ML** | scikit-learn (Random Forest, Decision Tree, SVM, MLP), XGBoost |
| **Federated Learning** | Custom FedAvg implementation with SGDClassifier partitioned datasets |
| **Database** | SQLite (zero-config) — easily swappable to PostgreSQL |
| **Security** | Werkzeug password hashing, session-based auth, secure file handling, RBAC |
| **Reports** | fpdf2 (PDF), csv (CSV) |

---

## Quick Start

### 1. Clone & Install

```bash
cd lalitha
python -m venv venv

# Windows
.\venv\Scripts\activate

# Linux / macOS
source venv/bin/activate

pip install -r requirements.txt
```

### 2. Run the Server

```bash
python app.py
```

The server starts at **http://127.0.0.1:5000**. On first launch it automatically:
- Creates the SQLite database (`ransomfed.db`)
- Trains all 5 ML models
- Runs 3 initial FedAvg rounds
- Seeds demo users, file analyses, threat intel, CI/CD pipelines, and alerts

### 3. Login

| Username | Password | Role |
|----------|----------|------|
| `admin` | `Admin@123` | Admin |
| `analyst` | `Analyst@123` | Analyst |
| `viewer` | `Viewer@123` | Viewer |

---

## Project Structure

```
lalitha/
├── app.py                      # Flask application factory & entry point
├── config.py                   # Configuration (paths, secrets, limits)
├── database.py                 # SQLAlchemy db instance
├── requirements.txt            # Python dependencies
├── README.md
│
├── models/
│   ├── __init__.py
│   └── entities.py             # 13 SQLAlchemy models (Users, Files, Detections, FL, CI/CD, etc.)
│
├── routes/
│   ├── __init__.py
│   ├── auth.py                 # Authentication blueprint (login, register, forgot/reset, profile)
│   ├── pages.py                # Page-rendering blueprint (all 13 pages)
│   └── api.py                  # REST API blueprint (all functional endpoints)
│
├── services/
│   ├── __init__.py
│   ├── analyzer.py             # Static file analysis (entropy, hashes, PE, suspicious strings)
│   ├── cicd_scanner.py         # Simulated 6-stage CI/CD supply chain scanner
│   ├── report_generator.py     # PDF & CSV report generation
│   └── seeder.py               # Initial database seeding with realistic demo data
│
├── ml_models/
│   ├── __init__.py
│   ├── ml_engine.py            # ML training, evaluation, prediction (5 algorithms)
│   └── artifacts/              # Trained model .joblib files & scaler
│
├── federated_learning/
│   ├── __init__.py
│   └── fed_engine.py           # FedAvg implementation (partitioned data, no raw sharing)
│
├── templates/                  # Jinja2 HTML templates
│   ├── base.html               # Master layout (sidebar, topbar, responsive shell)
│   ├── login.html
│   ├── register.html
│   ├── forgot_password.html
│   ├── reset_password.html
│   ├── dashboard.html
│   ├── detection.html
│   ├── file_analysis.html
│   ├── models.html
│   ├── federated.html
│   ├── threat_intel.html
│   ├── cicd.html
│   ├── alerts.html
│   ├── reports.html
│   ├── profile.html
│   └── settings.html
│
├── static/
│   ├── css/cyber.css           # Dark glassmorphism cybersecurity theme
│   └── js/app.js               # Global UI helpers & Chart.js defaults
│
├── uploads/                    # Uploaded files (safe static analysis only)
├── reports/                    # Generated PDF/CSV reports
└── venv/                       # Python virtual environment
```

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/dashboard/stats` | Dashboard KPIs + chart data |
| POST | `/api/detection/upload` | Upload file for ML-based static analysis |
| POST | `/api/detection/simulate` | Generate & analyze synthetic test sample |
| GET | `/api/models/metrics` | All 5 ML model metrics |
| POST | `/api/models/retrain` | Retrain all models with new seed |
| POST | `/api/models/activate` | Switch active classification model |
| GET | `/api/federated/status` | FL clients & round history |
| POST | `/api/federated/run-round` | Execute one FedAvg round |
| POST | `/api/federated/toggle-client` | Toggle client Active/Idle |
| POST | `/api/federated/reset` | Reset FL state & reinitialize |
| GET/POST | `/api/threat-intel` | Search or share threat indicators |
| DELETE | `/api/threat-intel/<id>` | Delete threat indicator |
| POST | `/api/cicd/scan` | Trigger pipeline security scan |
| POST | `/api/alerts/<id>/read` | Mark alert as read |
| POST | `/api/alerts/read-all` | Mark all alerts read |
| DELETE | `/api/alerts/<id>` | Delete alert |
| POST | `/api/reports/generate` | Generate PDF/CSV report |
| GET | `/api/reports/download/<id>` | Download generated report |
| POST | `/api/settings/update` | Update platform settings |

---

## Docker Deployment

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 5000
CMD ["gunicorn", "-b", "0.0.0.0:5000", "-w", "2", "app:app"]
```

```bash
docker build -t ransomfed .
docker run -p 5000:5000 ransomfed
```

---

## GitHub Actions CI/CD

A `.github/workflows/ci.yml` is included for automated testing and linting on push.

---

## Important Notes

- **No real malware is executed.** All file analysis is safe static analysis (entropy, string matching, hash calculation).
- **Simulated data is clearly labeled** wherever real external integrations (CI/CD webhooks, real ransomware samples) are not connected.
- **Federated Learning is genuine FedAvg** — raw training data never leaves client partitions; only model parameters are aggregated.
- The ML models are trained on synthetic behavioral feature datasets designed to mimic real static analysis feature distributions.

---

## License

MIT License — For educational and research purposes.
