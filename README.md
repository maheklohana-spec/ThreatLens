# ThreatLens

A defensive threat intelligence and risk-analysis project. This recovery branch reconstructs the backend from available source and retains the original repository history. The original Flutter source is in the separate recovery archive and still needs to be integrated.

## Backend (local development)
From the repository root, using PowerShell and Python 3.10+:

    py -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe -m pytest
    .\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

Open http://127.0.0.1:8000/docs for the interactive API.
POST /scan with {"indicator":"192.0.2.42","demo":true} for explicitly synthetic data. GET /health is a health check; GET /history returns local scan history. POST /bulk accepts up to 10 indicators. Live scans require server-side API keys, documented in .env.example. Do not paste keys into Flutter or commit .env.

Supports public IPs, domains and file hashes. Full URLs are not supported yet. The service queries fixed reputation provider endpoints; it does not connect to or execute anything at a target. Documentation IPs are demo-only. The original recovered count-based scoring algorithm is in backend/scoring.py; absent applicable evidence produces UNKNOWN, not a clean verdict. An incomplete IP scan has no combined score. Demo records are tagged and never represented as real observations.

## Recovery status
- Removed tracked Windows virtual environment from the current tree without rewriting history. Recreate it locally.
- Reconstructed validation, scoring, provider adapters, local SQLite history, demo mode and API tests.
- Original Flutter widgets, frontend integration, reports, containerization and deployment remain to be completed. Do not use the legacy frontend API adapter with real credentials.
- Local prototype only: no authentication or per-user history isolation yet; do not bind to a public interface.
