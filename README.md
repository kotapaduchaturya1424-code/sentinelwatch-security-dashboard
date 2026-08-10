# SentinelWatch

SentinelWatch is a defensive security-analytics dashboard. It ingests web/authentication logs, normalizes events, applies transparent detection rules, and presents an incident-focused analyst view.

> This project is intentionally defensive: it analyzes supplied logs and does not scan targets, exploit services, or make network changes.

## Highlights

- Detects password-spray / brute-force activity with time-window thresholds
- Flags suspicious client IPs from a configurable blocklist
- Detects request bursts and likely path traversal probes
- Gives each alert a severity, confidence score, explanation, and suggested response
- Includes a polished React dashboard and synthetic demo log data
- Ships with Docker Compose for one-command local startup

## Architecture

```text
Log file / API upload -> FastAPI parser -> Detection engine -> REST API -> React dashboard
```

## Run locally

Prerequisites: Python 3.11+ and Node 20+.

```bash
# terminal 1
cd backend
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000

# terminal 2
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. The UI includes a one-click demo-data loader.

## Docker

```bash
docker compose up --build
```

The dashboard is available on port 5173 and the API docs at `http://localhost:8000/docs`.

## API

- `POST /api/analyze` — submit newline-delimited JSON events
- `GET /api/overview` — dashboard metrics and active alerts
- `GET /api/events` — normalized recent events
- `POST /api/demo/load` — load the synthetic incident dataset

### Event format

```json
{"timestamp":"2026-08-10T09:20:00Z","ip":"203.0.113.24","event_type":"login","status":401,"username":"admin","path":"/login"}
```

## Detection logic

Rules live in `backend/app/detection.py`; thresholds are explicit, versionable, and deliberately easy to explain in an interview. For production, add persistent storage, authentication/RBAC, a message queue, SIEM connectors, and an IP reputation provider.

## Repository talking points

- Clear separation of ingestion, normalization, detection, and presentation layers
- Explainable, low-risk detection heuristics with analyst-ready triage guidance
- Containerized local environment and typed API contracts
- UI design focused on reducing time-to-triage

## License

MIT
