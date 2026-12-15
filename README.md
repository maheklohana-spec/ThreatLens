# ThreatLens

A Flutter and FastAPI local threat-intelligence dashboard for passive reputation analysis of public IPs, domain names and file hashes. It does not probe target systems or download suspicious files.

## Run locally on Windows

From the repository root, use two terminals.

Backend:

```cmd
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.venv\Scripts\python.exe -m pytest backend\tests -q
.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Frontend (web):

```cmd
flutter pub get
flutter analyze
flutter test
flutter run -d chrome --web-port=8080
```

Interactive API docs: http://127.0.0.1:8000/docs

Start with Demo mode and synthetic IP `192.0.2.66`. Live mode requires your own VirusTotal and AbuseIPDB credentials in `backend/.env` (copy `backend/.env.example`). Do not commit secrets, private scan history or virtual environments.

## Features

- Passive provider lookups, server-side credentials, bounded network timeouts.
- Deterministic threat score: 60% VirusTotal detection ratio, 40% AbuseIPDB confidence when both sources are available; single available source is reweighted. Missing evidence yields UNKNOWN.
- Threat DNA labels derived from available evidence, explicit synthetic demo mode.
- SQLite scan history, analysis detail and downloadable PDF reports (original HTML endpoint also retained).
- Bulk Scan: up to 10 demo indicators or 4 live indicators, sequential processing, duplicate detection, per-item errors and stopping on provider rate limits.
- Backend and Flutter automated tests.
- Dark analyst dashboard with responsive navigation, recent activity, live/demo-separated risk distribution, and backend reconnect control.

The score is a heuristic, not a calibrated probability or proof of safety. Full URL analysis, CI, Docker and deployment are not implemented in this restored version. This is a local single-user prototype; do not expose it publicly without authentication, access controls and rate limiting.

## Recovery

The `recovered-local` branch preserves the original local source. Main now uses that source as the baseline, rather than the temporary reconstruction, with targeted fixes for live domain/hash analysis and AbuseIPDB requests. Existing SQLite files are not migrated or uploaded. The earlier reconstructed backend remains in Git history.
