from io import BytesIO

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader

from backend.main import app


@pytest.fixture
def client(temp_db, no_credentials):
    with TestClient(app) as c:
        yield c


@pytest.mark.parametrize("indicator,expected", [
    ("192.0.2.66", "89/100"),
    ("203.0.113.99", "N/A (UNKNOWN)"),
])
def test_pdf_from_stored_scan(client, indicator, expected):
    scan = client.post("/api/analyze", json={
        "indicator": indicator, "mode": "demo"
    }).json()
    response = client.get(f"/api/reports/{scan['id']}/pdf")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert f"threatlens-report-{scan['id']}.pdf" in response.headers["content-disposition"]
    assert response.content.startswith(b"%PDF-")
    reader = PdfReader(BytesIO(response.content))
    text = "\n".join(page.extract_text() for page in reader.pages)
    assert indicator in text
    assert expected in text
    assert "DEMO MODE" in text
    assert "Known limitations" in text
    assert all("DEMO - SYNTHETIC" in page.extract_text() for page in reader.pages)


def test_missing_pdf(client):
    assert client.get("/api/reports/99999/pdf").status_code == 404


def test_live_unknown_pdf(client):
    scan = client.post("/api/analyze", json={
        "indicator": "8.8.8.8", "mode": "live"
    }).json()
    response = client.get(f"/api/reports/{scan['id']}/pdf")
    text = "\n".join(p.extract_text() for p in PdfReader(BytesIO(response.content)).pages)
    assert "N/A (UNKNOWN)" in text
    assert "DEMO MODE" not in text
