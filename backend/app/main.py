import json
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from .detection import detect
from .models import SecurityEvent

app = FastAPI(title="SentinelWatch API", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"], allow_methods=["*"], allow_headers=["*"])
events: list[SecurityEvent] = []

class AnalysisRequest(BaseModel):
    raw_events: str

def overview():
    alerts = detect(events)
    return {"events_processed": len(events), "active_alerts": len(alerts),
            "critical_alerts": sum(a.severity == "critical" for a in alerts),
            "unique_ips": len({e.ip for e in events}), "alerts": alerts}

@app.get("/api/overview")
def get_overview(): return overview()

@app.get("/api/events")
def get_events(): return sorted(events, key=lambda e: e.timestamp, reverse=True)[:100]

@app.post("/api/analyze")
def analyze(payload: AnalysisRequest):
    global events
    try:
        parsed = [SecurityEvent.model_validate_json(line) for line in payload.raw_events.splitlines() if line.strip()]
    except Exception as exc:
        raise HTTPException(422, f"Invalid newline-delimited JSON: {exc}")
    events = parsed
    return overview()

@app.post("/api/demo/load")
def load_demo():
    global events
    source = Path(__file__).parent / "demo_events.jsonl"
    events = [SecurityEvent.model_validate(json.loads(line)) for line in source.read_text().splitlines()]
    return overview()
