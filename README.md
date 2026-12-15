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

## Run backend with Docker

Requires Docker Desktop (Linux containers) or Docker Engine with Compose v2.
From the repository root, create `backend/.env` from `backend/.env.example`
only if it does not already exist. Blank keys work in Demo mode. Stop any
locally running Uvicorn server on port 8000 before starting the container.

```powershell
docker compose up --build -d
docker compose ps
Invoke-RestMethod http://127.0.0.1:8000/health
docker compose logs --tail=50 backend
```

Run the existing Flutter web frontend in a separate terminal using
`flutter run -d chrome --web-port=8080`. It connects to the containerized
backend through the same localhost API address as before.

The image runs as a non-root user with a read-only root filesystem, a writable
temporary directory and a named SQLite volume. Only the backend port on
127.0.0.1 is published. The build context excludes .env, databases, tests and
virtual environments. API credentials are supplied at container runtime;
never distribute a container environment containing secrets.

The container's scan history starts in a separate named volume, not the
existing local database. `docker compose down` stops the service while
preserving this volume; do not use `down -v` unless you intend to erase
the container's scan history. Restart using `docker compose up -d`. After
changing credentials, use `docker compose up -d --force-recreate`.
This is a local-only development setup, not a public deployment.

## Features

- Passive provider lookups, server-side credentials, bounded network timeouts.
- Deterministic threat score: 60% VirusTotal detection ratio, 40% AbuseIPDB confidence when both sources are available; single available source is reweighted. Missing evidence yields UNKNOWN.
- Threat DNA labels derived from available evidence, explicit synthetic demo mode.
- SQLite scan history, analysis detail and downloadable PDF reports (original HTML endpoint also retained).
- Bulk Scan: up to 10 demo indicators or 4 live indicators, sequential processing, duplicate detection, per-item errors and stopping on provider rate limits.
- Backend and Flutter automated tests.
- Dark analyst dashboard with responsive navigation, recent activity, live/demo-separated risk distribution, and backend reconnect control.

The score is a heuristic, not a calibrated probability or proof of safety. Full URL analysis, CI and public deployment are not implemented in this restored version. This is a local single-user prototype; do not expose it publicly without authentication, access controls and rate limiting.

## Recovery

The `recovered-local` branch preserves the original local source. Main now uses that source as the baseline, rather than the temporary reconstruction, with targeted fixes for live domain/hash analysis and AbuseIPDB requests. Existing SQLite files are not migrated or uploaded. The earlier reconstructed backend remains in Git history.
