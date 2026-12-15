"""ThreatLens local-development API."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .providers import abuseipdb, virustotal
from .scoring import calculate_threat_score, classify_risk
from .validation import InvalidIndicator, is_demo_ip, validate_indicator

load_dotenv()
app = FastAPI(title="ThreatLens", version="0.1.0")

class ScanRequest(BaseModel):
    indicator: str = Field(min_length=1, max_length=300)
    demo: bool = False

class BulkRequest(BaseModel):
    indicators: list[str] = Field(min_length=1, max_length=10)
    demo: bool = False

def db():
    connection = sqlite3.connect(os.getenv("THREATLENS_DB", "threatlens.db"), timeout=5)
    connection.execute("CREATE TABLE IF NOT EXISTS threatlens_scans_v1 (id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, result TEXT NOT NULL)")
    return connection

def persist(result):
    with closing(db()) as connection:
        with connection:
            cursor = connection.execute("INSERT INTO threatlens_scans_v1 (created_at, result) VALUES (?, ?)", (result["created_at"], json.dumps(result)))
            return cursor.lastrowid

def analyze(raw, demo):
    try:
        indicator = validate_indicator(raw)
        if not demo and indicator.type == "ip" and is_demo_ip(indicator.value):
            raise InvalidIndicator("Documentation IPs are demo-only.")
    except InvalidIndicator as exc:
        raise HTTPException(422, str(exc)) from exc

    if demo:
        vt = {"status": "ok", "malicious": 7, "suspicious": 2, "harmless": 45, "undetected": 12}
        abuse = {"status": "ok", "confidence": 80} if indicator.type == "ip" else {"status": "not_applicable"}
    else:
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            vt = virustotal(client, indicator)
            abuse = abuseipdb(client, indicator)

    applicable = [vt] + ([abuse] if indicator.type == "ip" else [])
    complete = all(source["status"] == "ok" for source in applicable)
    available = any(source["status"] == "ok" for source in applicable)
    score = None
    if complete:
        score = calculate_threat_score(vt["malicious"], vt["suspicious"], abuse.get("confidence", 0))
        # For non-IP indicators only the 75-point VT component applies.
        if indicator.type != "ip":
            score = round(score / 75 * 100, 1)
    result = {
        "indicator": indicator.value, "type": indicator.type,
        "demo": demo, "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "complete" if complete else "partial" if available else "unknown",
        "score": score, "risk": classify_risk(score) if score is not None else "UNKNOWN",
        "sources": {"virustotal": vt, "abuseipdb": abuse},
    }
    result["id"] = persist(result)
    return result

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/scan")
def scan(request: ScanRequest):
    return analyze(request.indicator, request.demo)

@app.post("/bulk")
def bulk(request: BulkRequest):
    results = []
    for raw in request.indicators:
        try:
            results.append(analyze(raw, request.demo))
        except HTTPException as exc:
            results.append({"indicator": raw, "status": "invalid", "detail": exc.detail})
    return {"results": results}

@app.get("/history")
def history():
    with closing(db()) as connection:
        rows = connection.execute("SELECT id, result FROM threatlens_scans_v1 ORDER BY id DESC LIMIT 100").fetchall()
    return {"results": [{**json.loads(payload), "id": id_} for id_, payload in rows]}
