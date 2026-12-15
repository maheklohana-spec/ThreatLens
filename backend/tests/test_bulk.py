from fastapi.testclient import TestClient
from backend import main, providers
import pytest


@pytest.fixture
def client(temp_db, no_credentials):
    with TestClient(main.app) as c:
        yield c


def test_demo_bulk_and_history(client):
    response = client.post("/api/analyze/bulk", json={
        "indicators": ["192.0.2.66", "203.0.113.10", "127.0.0.1",
                       "192.0.2.66", "203.0.113.99"],
        "mode": "demo",
    })
    assert response.status_code == 200
    rows = response.json()["results"]
    assert [r["status"] for r in rows] == [
        "analyzed", "analyzed", "invalid", "duplicate", "analyzed"]
    assert rows[0]["result"]["risk_level"] == "CRITICAL"
    assert rows[1]["result"]["risk_level"] == "LOW"
    assert rows[4]["result"]["threat_score"] is None
    assert all(r["result"]["mode"] == "demo" for r in rows if "result" in r)
    assert len(client.get("/api/history").json()["scans"]) == 3


def test_limits(client):
    for indicators, mode, code in [
        ([], "demo", 422),
        (["example.com"] * 11, "demo", 422),
        (["example.com"] * 5, "live", 400),
        (["example.com"], "invalid", 400),
    ]:
        assert client.post("/api/analyze/bulk", json={
            "indicators": indicators, "mode": mode}).status_code == code


def test_live_rate_limit_stops_batch(client, monkeypatch):
    calls = []

    async def vt(http, indicator, itype):
        calls.append(indicator)
        return providers.ProviderResult(status="error:rate_limited",
                                        reason="rate_limited")

    monkeypatch.setattr(providers, "virustotal_lookup", vt)
    response = client.post("/api/analyze/bulk", json={
        "indicators": ["example.com", "example.org"], "mode": "live"})
    body = response.json()
    assert body["rate_limited"] is True
    assert calls == ["example.com"]
    assert body["results"][0]["result"]["risk_level"] == "UNKNOWN"
    assert body["results"][1]["status"] == "skipped"
