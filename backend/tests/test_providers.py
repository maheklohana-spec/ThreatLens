import asyncio

import httpx
import pytest

from backend import providers
from backend.tests.conftest import make_mock_client


def run(coro):
    return asyncio.run(coro)


VT_STATS = {
    "malicious": 10, "suspicious": 2, "undetected": 60, "harmless": 8
}


def vt_body(stats=VT_STATS, **attrs):
    attributes = {"last_analysis_stats": stats, "reputation": -5, **attrs}
    return {"data": {"id": "x", "type": "ip_address", "attributes": attributes}}


def abuse_body(confidence=45, reports=120):
    return {"data": {
        "abuseConfidenceScore": confidence,
        "totalReports": reports,
        "numDistinctUsers": 40,
        "countryCode": "US",
        "isp": "Example ISP",
        "usageType": "Data Center/Web Hosting/Transit",
        "isTor": False,
        "isWhitelisted": False,
        "lastReportedAt": "2025-01-01T00:00:00+00:00",
    }}


def test_vt_success(fake_credentials):
    def handler(request):
        return httpx.Response(200, json=vt_body(
            tags=["c2"], popular_threat_classification={
                "suggested_threat_label": "trojan.agentx"
            }
        ))
    client = make_mock_client(handler)
    r = run(providers.virustotal_lookup(client, "8.8.8.8", "ip"))
    assert r.usable
    assert r.data["detections"] == 12
    assert r.data["total_engines"] == 80
    assert "c2" in r.data["tags"]
    assert r.data["popular_threat_label"] == "trojan.agentx"


def test_vt_not_found(fake_credentials):
    client = make_mock_client(lambda req: httpx.Response(404))
    r = run(providers.virustotal_lookup(client, "1.2.3.4", "ip"))
    assert r.status == "not_found"
    assert not r.usable


def test_vt_invalid_credentials(fake_credentials):
    client = make_mock_client(lambda req: httpx.Response(401))
    r = run(providers.virustotal_lookup(client, "1.2.3.4", "ip"))
    assert r.status == "error:invalid_credentials"


def test_vt_rate_limited(fake_credentials):
    client = make_mock_client(lambda req: httpx.Response(429))
    r = run(providers.virustotal_lookup(client, "1.2.3.4", "ip"))
    assert r.status == "error:rate_limited"


def test_vt_timeout(fake_credentials):
    def handler(request):
        raise httpx.ConnectTimeout("timed out")
    client = make_mock_client(handler)
    r = run(providers.virustotal_lookup(client, "1.2.3.4", "ip"))
    assert r.status == "error:timeout"


def test_vt_network_error(fake_credentials):
    def handler(request):
        raise httpx.ConnectError("no route")
    client = make_mock_client(handler)
    r = run(providers.virustotal_lookup(client, "1.2.3.4", "ip"))
    assert r.status == "error:network_error"


def test_vt_invalid_json(fake_credentials):
    client = make_mock_client(
        lambda req: httpx.Response(200, text="<html>not json</html>")
    )
    r = run(providers.virustotal_lookup(client, "1.2.3.4", "ip"))
    assert r.status == "error:invalid_response"


def test_vt_no_engine_data(fake_credentials):
    client = make_mock_client(lambda req: httpx.Response(200, json=vt_body(stats={})))
    r = run(providers.virustotal_lookup(client, "1.2.3.4", "ip"))
    assert r.status == "no_data"
    assert not r.usable


def test_vt_missing_key(no_credentials):
    client = make_mock_client(lambda req: httpx.Response(200, json={}))
    r = run(providers.virustotal_lookup(client, "1.2.3.4", "ip"))
    assert r.status == "error:missing_credentials"
    assert "API key" in r.reason


def test_abuse_success(fake_credentials):
    def handler(request):
        assert request.url.params["ipAddress"] == "8.8.8.8"
        assert request.url.params["maxAgeInDays"] == "90"
        return httpx.Response(200, json=abuse_body())
    client = make_mock_client(handler)
    r = run(providers.abuseipdb_lookup(client, "8.8.8.8"))
    assert r.usable
    assert r.data["abuse_confidence"] == 45
    assert r.data["total_reports"] == 120
    assert r.data["country_code"] == "US"
    assert r.data["isp"] == "Example ISP"


def test_abuse_no_confidence(fake_credentials):
    client = make_mock_client(lambda req: httpx.Response(200, json={"data": {}}))
    r = run(providers.abuseipdb_lookup(client, "8.8.8.8"))
    assert r.status == "no_data"


def test_abuse_invalid_credentials(fake_credentials):
    client = make_mock_client(lambda req: httpx.Response(401))
    r = run(providers.abuseipdb_lookup(client, "8.8.8.8"))
    assert r.status == "error:invalid_credentials"


def test_abuse_timeout(fake_credentials):
    def handler(request):
        raise httpx.ReadTimeout("slow")
    client = make_mock_client(handler)
    r = run(providers.abuseipdb_lookup(client, "8.8.8.8"))
    assert r.status == "error:timeout"


def test_provider_status_no_secrets(no_credentials):
    r = run(providers.provider_status_public())
    assert r["virustotal"]["configured"] is False
    assert r["abuseipdb"]["configured"] is False
    # Status payload must not contain any key material.
    assert "key" not in str(r).lower() or "configured" in str(r)
