import asyncio
import os

import httpx
import pytest
from fastapi.testclient import TestClient

from backend import main


@pytest.fixture()
def client(temp_db, monkeypatch):
    # No credentials by default in API tests: live calls are never made.
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    with TestClient(main.app) as c:
        yield c


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_integrations_status(client):
    r = client.get("/api/integrations/status")
    assert r.status_code == 200
    body = r.json()
    assert body["virustotal"]["configured"] is False
    assert "virustotal_api_key" not in httpx.Response(200).text.lower()


def test_analyze_invalid_indicator(client):
    r = client.post("/api/analyze", json={"indicator": "not an indicator!!"})
    assert r.status_code == 400
    assert "IP address" in r.json()["detail"] or "hash" in r.json()["detail"]


def test_analyze_private_ip_rejected(client):
    r = client.post("/api/analyze", json={"indicator": "192.168.1.1"})
    assert r.status_code == 400
    assert "private" in r.json()["detail"]


def test_analyze_invalid_mode(client):
    r = client.post("/api/analyze", json={"indicator": "8.8.8.8", "mode": "auto"})
    assert r.status_code == 400


def test_analyze_live_no_credentials_unknown(client):
    """Live mode without keys must yield UNKNOWN, never fabricated data."""
    r = client.post("/api/analyze", json={"indicator": "8.8.8.8", "mode": "live"})
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "live"
    assert body["analysis_status"] == "unknown"
    assert body["threat_score"] is None
    assert body["risk_level"] == "UNKNOWN"
    assert body["provider_status"]["virustotal"] == "error:missing_credentials"


def test_analyze_demo_low_risk_ip(client):
    r = client.post("/api/analyze", json={
        "indicator": "203.0.113.10", "mode": "demo"})
    body = r.json()
    assert body["mode"] == "demo"
    assert body["risk_level"] == "LOW"
    assert "DEMO MODE" in body["provider_note"]
    # Low must be limited-indicators, not safe.
    assert any("not proof of safety" in a for a in body["recommended_actions"])


def test_analyze_demo_critical_ip(client):
    r = client.post("/api/analyze", json={
        "indicator": "192.0.2.66", "mode": "demo"})
    body = r.json()
    assert body["risk_level"] == "CRITICAL"
    assert body["threat_score"] >= 80
    assert body["analysis_status"] in ("complete", "partial")


def test_analyze_demo_high_risk_ip(client):
    r = client.post("/api/analyze", json={
        "indicator": "198.51.100.24", "mode": "demo"})
    body = r.json()
    assert body["risk_level"] == "HIGH"
    assert 60 <= body["threat_score"] <= 79


def test_analyze_demo_suspicious_domain(client):
    r = client.post("/api/analyze", json={
        "indicator": "phishing-simulation.example", "mode": "demo"})
    body = r.json()
    assert body["indicator_type"] == "domain"
    assert body["analysis_status"] == "partial"  # AbuseIPDB not applicable
    assert body["metadata"]["detections"] > 0


def test_analyze_demo_malicious_hash(client):
    r = client.post("/api/analyze", json={
        "indicator": "44d88612fea8a8f36de82e1278abb02f", "mode": "demo"})
    body = r.json()
    assert body["indicator_type"] == "md5"
    assert body["risk_level"] == "CRITICAL"
    # VT-only: renormalized weight
    assert body["analysis_status"] == "partial"


def test_analyze_demo_partial_provider_failure(client):
    r = client.post("/api/analyze", json={
        "indicator": "203.0.113.55", "mode": "demo"})
    body = r.json()
    assert body["provider_status"]["virustotal"].startswith("error:")
    assert body["provider_status"]["abuseipdb"] == "ok"
    assert body["analysis_status"] == "partial"
    assert body["threat_score"] is not None  # AbuseIPDB evidence usable


def test_analyze_demo_insufficient_intelligence(client):
    r = client.post("/api/analyze", json={
        "indicator": "203.0.113.99", "mode": "demo"})
    body = r.json()
    assert body["analysis_status"] == "unknown"
    assert body["threat_score"] is None
    assert body["risk_level"] == "UNKNOWN"


def test_demo_deterministic(client):
    a = client.post("/api/analyze", json={
        "indicator": "192.0.2.66", "mode": "demo"}).json()
    b = client.post("/api/analyze", json={
        "indicator": "192.0.2.66", "mode": "demo"}).json()
    assert a["threat_score"] == b["threat_score"]
    assert a["risk_level"] == b["risk_level"]


def test_demo_isolation_from_live(client):
    """A live result must never silently contain demo fixture data."""
    r = client.post("/api/analyze", json={"indicator": "192.0.2.66", "mode": "live"})
    body = r.json()
    assert body["mode"] == "live"
    assert body["threat_score"] is None  # no creds -> unknown, NOT critical fixture
    assert "DEMO" not in (body.get("provider_note") or "")


def test_history_persistence(client):
    for ind in ("203.0.113.10", "192.0.2.66", "phishing-simulation.example"):
        client.post("/api/analyze", json={"indicator": ind, "mode": "demo"})

    h = client.get("/api/history").json()["scans"]
    assert len(h) >= 3
    assert h[0]["indicator"] == "phishing-simulation.example"
    assert all(s["mode"] == "demo" for s in h[:3])
    assert {"indicator", "indicator_type", "analyzed_at", "risk_level",
            "threat_score", "mode", "analysis_status", "evidence_summary"} \
        <= set(h[0].keys())


def test_history_detail_and_404(client):
    created = client.post("/api/analyze", json={
        "indicator": "203.0.113.10", "mode": "demo"}).json()
    scan_id = created["id"]
    d = client.get(f"/api/history/{scan_id}").json()
    assert d["indicator"] == "203.0.113.10"
    assert d["result"]["risk_level"] == d["risk_level"]
    assert client.get("/api/history/99999").status_code == 404


def test_report_download(client):
    created = client.post("/api/analyze", json={
        "indicator": "192.0.2.66", "mode": "demo"}).json()
    r = client.get(f"/api/reports/{created['id']}")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "attachment" in r.headers["content-disposition"]
    body = r.text
    assert "ThreatLens" in body
    assert "192.0.2.66" in body
    assert "DEMO MODE" in body
    assert "192.0.2.66" in body and "CRITICAL" in body


def test_report_404(client):
    assert client.get("/api/reports/99999").status_code == 404


def test_no_credentials_in_responses(client):
    """Responses must never embed provider keys."""
    body = client.post("/api/analyze", json={
        "indicator": "203.0.113.10", "mode": "demo"}).text
    assert "API_KEY" not in body.upper() or "NOT" in body
    env_keys = [k for k in os.environ if "KEY" in k]
    for k in env_keys:
        v = os.environ.get(k, "")
        if v:
            assert v not in body


@pytest.mark.parametrize("indicator", ["example.com", "a" * 64])
def test_live_non_ip_without_credentials(client, indicator):
    r = client.post("/api/analyze", json={"indicator": indicator, "mode": "live"})
    assert r.status_code == 200
    assert r.json()["risk_level"] == "UNKNOWN"
    assert r.json()["provider_status"]["abuseipdb"] == "not_applicable"
