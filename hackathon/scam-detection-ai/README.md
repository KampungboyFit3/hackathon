# AI-Powered Scam & Fraud Detection Assistant

An enterprise-grade system combining rule-based detection, classical machine learning, and transformer-based NLP with explainable AI (SHAP) to detect scams and fraud across SMS, email, and URLs in real-time.

## Architecture Overview

The system is structured around a five-layer pipeline:

| Layer | Component | Responsibility |
|-------|-----------|-----------------|
| 1 — Input | Multi-Channel Ingestion | Receive SMS, email, chat, URLs via API |
| 2 — Pre-processing | Parser & Feature Eng. | Normalize text, extract URL/email features |
| 3 — Detection | Hybrid ML Engine | Rule engine + XGBoost + DistilBERT ensemble |
| 4 — Scoring | Risk Score Calculator | Weighted aggregation → 0–100 score |
| 5 — Output | Explainability + Alert | SHAP report, user warning, IOC enrichment |

## Technology Stack

- **NLP Models**: DistilBERT, spaCy, NLTK
- **ML Framework**: scikit-learn, XGBoost
- **Explainability**: SHAP, LIME
- **API**: FastAPI + Uvicorn
- **Database**: PostgreSQL + Redis
- **Containerization**: Docker + Docker Compose
- **Monitoring**: Prometheus + Grafana

## Quick Start

### 1. Setup Environment

```bash
python -m venv venv
source venv/Scripts/activate  # Windows
pip install -r requirements.txt
python -m spacy download en_core_web_sm
```

### 2. Download Datasets

```bash
python src/data/download_datasets.py
```

### 3. Run Preprocessing

```bash
python src/preprocessing/preprocess.py
```

### 4. Train Models

```bash
python src/models/train_ensemble.py
```

### 5. Start API

```bash
uvicorn api.main:app --reload
```

Visit: http://localhost:8000/docs

## API Endpoints

### POST /analyze/message
Analyze SMS/chat message for scam indicators.

### POST /analyze/email
Analyze email with headers and body for phishing indicators.

### POST /analyze/url
Analyze URL for malicious indicators.

### GET /report/{id}
Retrieve full explainability report with SHAP breakdown.

### GET /health
Service liveness probe.

## Project Structure

```
.
├── api/                 # FastAPI backend
├── src/
│   ├── data/           # Data acquisition and handling
│   ├── preprocessing/  # Text and feature engineering
│   ├── models/         # ML and NLP models
│   ├── detection/      # Detection engine logic
│   ├── scoring/        # Risk scoring layer
│   └── explainability/ # SHAP integration
├── frontend/           # React dashboard
├── notebooks/          # Jupyter notebooks for EDA
├── tests/              # Unit and integration tests
└── data/               # Data directory (not in repo)
```

## Evaluation Targets

| Metric | Target | Rationale |
|--------|--------|-----------|
| Precision | > 95% | Minimize false positives |
| Recall | > 90% | Maximize scam catch rate |
| F1-Score | > 92% | Balanced performance |
| Latency | < 500ms | Real-time analysis |
| AUC-ROC | > 0.97 | Strong discriminative ability |

## Security Considerations

- No raw PII stored post-analysis
- JWT authentication for all API endpoints
- Rate limiting (100 req/min per key)
- Full audit logging for DFIR compliance
- Model poisoning protection
- Adversarial testing suite

## License

Internal / Confidential
