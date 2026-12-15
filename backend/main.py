"""ThreatLens FastAPI backend.

Local dev server for the ThreatLens Flutter frontend. Binds to 127.0.0.1,
CORS restricted to local dev origins, credentials server-side only.
"""
from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

from . import database, demo_data, providers, reports, scoring
from . import dna as dna_module
from .validation import InvalidIndicator, validate_indicator

DEV_ORIGINS = [
    "http://localhost:8080",
    "http://127.0.0.1:8080",
    "http://localhost:5000",
    "http://127.0.0.1:5000",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    database.init_db()
    app.state.http = httpx.AsyncClient(follow_redirects=False)
    yield
    await app.state.http.aclose()


app = FastAPI(title="ThreatLens API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=DEV_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


class AnalyzeRequest(BaseModel):
    indicator: str
    mode: str = "live"  # "live" | "demo"


class BulkAnalyzeRequest(BaseModel):
    indicators: list[str] = Field(min_length=1, max_length=10)
    mode: str = "demo"


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "service": "threatlens-backend"}


@app.get("/api/integrations/status")
async def integrations_status() -> dict[str, Any]:
    return await providers.provider_status_public()


def _evidence_list(vt: providers.ProviderResult | None,
                    abuse: providers.ProviderResult | None) -> list[dict[str, str]]:
    ev: list[dict[str, str]] = []
    if vt and vt.usable and vt.data:
        ev.append({
            "source": "VirusTotal",
            "detail": (
                f"{vt.data['detections']} of {vt.data['total_engines']} engine "
                f"verdicts ({vt.data['malicious']} malicious, "
                f"{vt.data['suspicious']} suspicious) flag this indicator."
            ),
        })
        if vt.data.get("popular_threat_label"):
            ev.append({
                "source": "VirusTotal",
                "detail": f"Popular threat label: {vt.data['popular_threat_label']}",
            })
        if vt.data.get("tags"):
            ev.append({
                "source": "VirusTotal",
                "detail": f"Tags: {', '.join(vt.data['tags'])}",
            })
    if abuse and abuse.usable and abuse.data:
        ev.append({
            "source": "AbuseIPDB",
            "detail": (
                f"Abuse confidence {abuse.data['abuse_confidence']}/100 from "
                f"{abuse.data['total_reports']} reports by "
                f"{abuse.data['num_distinct_users']} distinct reporters."
            ),
        })
        if abuse.data.get("usage_type"):
            ev.append({
                "source": "AbuseIPDB",
                "detail": f"Usage type: {abuse.data['usage_type']}",
            })
    return ev


def _metadata(vt: providers.ProviderResult | None,
              abuse: providers.ProviderResult | None) -> dict[str, Any]:
    md: dict[str, Any] = {
        "country": None, "isp": None, "asn": None,
        "detections": None, "total_engines": None,
        "abuse_confidence": None, "report_count": None, "tags": [],
    }
    if vt and vt.usable and vt.data:
        md["detections"] = vt.data["detections"]
        md["total_engines"] = vt.data["total_engines"]
        md["tags"] = list(vt.data.get("tags") or [])
        if vt.data.get("popular_threat_label"):
            md["tags"].append(vt.data["popular_threat_label"])
        md["country"] = vt.data.get("country")
        md["isp"] = vt.data.get("as_owner")
        md["asn"] = vt.data.get("asn")
    if abuse and abuse.usable and abuse.data:
        md["abuse_confidence"] = abuse.data["abuse_confidence"]
        md["report_count"] = abuse.data["total_reports"]
        md["country"] = md["country"] or abuse.data.get("country_code")
        md["isp"] = md["isp"] or abuse.data.get("isp")
        if abuse.data.get("usage_type"):
            md["tags"].append(f"usage: {abuse.data['usage_type']}")
    return md


def _abuse_not_applicable() -> providers.ProviderResult:
    return providers.ProviderResult(
        status="not_applicable", reason="AbuseIPDB handles IP addresses only"
    )


async def analyze_indicator(client: httpx.AsyncClient, indicator: str,
                            itype: str, mode: str) -> dict[str, Any]:
    if mode == "demo":
        fixture = demo_data.demo_fixture(indicator, itype)
        vt = fixture["virustotal"]
        abuse = fixture["abuseipdb"] if itype == "ip" else _abuse_not_applicable()
    else:
        if itype == "ip":
            vt, abuse = await asyncio.gather(
                providers.virustotal_lookup(client, indicator, itype),
                providers.abuseipdb_lookup(client, indicator),
            )
        else:
            vt = await providers.virustotal_lookup(client, indicator, itype)
            abuse = _abuse_not_applicable()

    provider_status = {
        "virustotal": vt.status if vt else "not_applicable",
        "abuseipdb": abuse.status if abuse else "not_applicable",
    }

    vt_usable = bool(vt and vt.usable and vt.data)
    abuse_usable = bool(
        abuse and abuse.usable and abuse.data
        and abuse.data.get("abuse_confidence") is not None
    )

    if mode == "demo":
        provider_note = demo_data.DEMO_NOTE
    else:
        notes = []
        for res, name in ((vt, "VirusTotal"), (abuse, "AbuseIPDB")):
            if res and not res.usable and res.status != "not_applicable":
                notes.append(f"{name}: {res.reason}")
        provider_note = "; ".join(notes) or "All applicable providers responded."

    scores = scoring.compute_scores(
        vt.data if vt_usable else None,
        abuse.data if abuse_usable else None,
    )

    result: dict[str, Any] = {
        "indicator": indicator,
        "indicator_type": itype,
        "mode": mode,
        "analysis_status": scores["analysis_status"],
        "threat_score": scores["threat_score"],
        "risk_level": scores["risk_level"],
        "vt_score": scores["vt_score"],
        "abuse_score": scores["abuse_score"],
        "scoring_explanation": scores["explanation"],
        "provider_status": provider_status,
        "evidence": _evidence_list(vt, abuse),
        "metadata": _metadata(vt, abuse),
        "threat_dna": dna_module.build_dna(
            vt.data if vt_usable else None,
            abuse.data if abuse_usable else None,
        ),
        "recommended_actions": scoring.recommended_actions(scores["risk_level"], itype),
        "analyzed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "provider_note": provider_note,
    }

    scan_id = database.save_scan(result)
    result["id"] = scan_id
    return result


@app.post("/api/analyze")
async def analyze(req: AnalyzeRequest) -> JSONResponse:
    mode = (req.mode or "live").strip().lower()
    if mode not in ("live", "demo"):
        raise HTTPException(status_code=400, detail="mode must be 'live' or 'demo'")
    try:
        v = validate_indicator(req.indicator)
    except InvalidIndicator as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    try:
        result = await analyze_indicator(app.state.http, v.value, v.type, mode)
    except HTTPException:
        raise
    except Exception:
        # Provider layer already converts provider failures into partial
        # results; anything reaching here is unexpected. Don't leak details.
        raise HTTPException(status_code=502, detail="Analysis failed unexpectedly.")

    return JSONResponse(result)


@app.post("/api/analyze/bulk")
async def analyze_bulk(req: BulkAnalyzeRequest) -> dict[str, Any]:
    """Process a bounded batch sequentially. Stop on provider rate limits."""
    mode = req.mode.strip().lower()
    if mode not in ("live", "demo"):
        raise HTTPException(400, "mode must be 'live' or 'demo'")
    if mode == "live" and len(req.indicators) > 4:
        raise HTTPException(400, "Live batches are limited to 4 indicators.")
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    rate_limited = False
    for raw in req.indicators:
        item: dict[str, Any] = {"indicator": raw[:300]}
        if rate_limited:
            results.append({**item, "status": "skipped",
                            "detail": "Provider rate limit reached; retry later."})
            continue
        try:
            v = validate_indicator(raw)
        except InvalidIndicator as exc:
            results.append({**item, "status": "invalid", "detail": str(exc)})
            continue
        key = (v.type, v.value)
        if key in seen:
            results.append({**item, "status": "duplicate",
                            "detail": "Already included in this batch."})
            continue
        seen.add(key)
        try:
            # Bound total time per indicator, including provider operations.
            result = await asyncio.wait_for(
                analyze_indicator(app.state.http, v.value, v.type, mode),
                timeout=30,
            )
        except asyncio.TimeoutError:
            results.append({**item, "status": "error", "detail": "Analysis timed out."})
            continue
        except Exception:
            results.append({**item, "status": "error", "detail": "Analysis failed unexpectedly."})
            continue
        results.append({**item, "status": "analyzed", "result": result})
        if mode == "live" and "error:rate_limited" in result["provider_status"].values():
            rate_limited = True
    return {"mode": mode, "results": results, "rate_limited": rate_limited}


@app.get("/api/history")
def history(limit: int = 50) -> dict[str, Any]:
    limit = max(1, min(limit, 200))
    return {"scans": database.list_scans(limit)}


@app.get("/api/history/{scan_id}")
def history_detail(scan_id: int) -> dict[str, Any]:
    scan = database.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@app.get("/api/reports/{scan_id}", response_class=HTMLResponse)
def report(scan_id: int) -> HTMLResponse:
    scan = database.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return HTMLResponse(
        content=reports.build_html_report(scan),
        headers={
            "Content-Disposition":
                f'attachment; filename="threatlens-report-{scan_id}.html"'
        },
    )


@app.get("/api/reports/{scan_id}/pdf", response_class=Response,
         responses={200: {"content": {"application/pdf": {}}}})
def report_pdf(scan_id: int) -> Response:
    scan = database.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return Response(
        content=reports.build_pdf_report(scan),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="threatlens-report-{scan_id}.pdf"',
            "Cache-Control": "no-store",
        },
    )
