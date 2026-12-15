import httpx
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from backend.providers import virustotal
from backend.scoring import calculate_threat_score, classify_risk
from backend.validation import InvalidIndicator, validate_indicator

@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("THREATLENS_DB", str(tmp_path / "test.db"))
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    return TestClient(app)

@pytest.mark.parametrize("value,kind", [("8.8.8.8","ip"), ("example.com","domain"), ("a"*32,"md5"), ("a"*64,"sha256")])
def test_validation(value, kind):
    assert validate_indicator(value).type == kind

@pytest.mark.parametrize("value", ["127.0.0.1","100.64.0.1","192.168.1.2","https://example.com","999.1.1.1"])
def test_invalid(value):
    with pytest.raises(InvalidIndicator):
        validate_indicator(value)

def test_scoring():
    assert calculate_threat_score(50, 10, 100) == 100
    assert classify_risk(80) == "CRITICAL"
    assert classify_risk(60) == "HIGH"
    assert classify_risk(30) == "SUSPICIOUS"

def test_demo_history(client):
    result = client.post("/scan", json={"indicator":"192.0.2.42", "demo":True}).json()
    assert result["demo"] is True
    assert result["risk"] == "CRITICAL"
    assert client.get("/history").json()["results"][0]["id"] == result["id"]

def test_missing_credentials_is_unknown(client):
    result = client.post("/scan", json={"indicator":"8.8.8.8"}).json()
    assert result["score"] is None
    assert result["risk"] == "UNKNOWN"

def test_live_demo_ip_rejected(client):
    assert client.post("/scan", json={"indicator":"192.0.2.42"}).status_code == 422

def test_provider_rate_limit(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "fake-test-key")
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(429))) as client:
        assert virustotal(client, validate_indicator("example.com"))["status"] == "rate_limited"

def test_bulk(client):
    result = client.post("/bulk", json={"indicators":["192.0.2.42", "127.0.0.1"], "demo":True}).json()
    assert result["results"][0]["demo"] is True
    assert result["results"][1]["status"] == "invalid"
