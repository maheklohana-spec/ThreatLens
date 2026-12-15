import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    """Each test gets an isolated SQLite file."""
    db = tmp_path / "test.db"
    monkeypatch.setenv("THREATLENS_DB", str(db))
    from backend import database
    database.init_db()
    return str(db)


@pytest.fixture()
def no_credentials(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)


@pytest.fixture()
def fake_credentials(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-vt-key")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-abuse-key")


def make_mock_client(handler):
    """Build an httpx.AsyncClient backed by a MockTransport handler."""
    import httpx
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))
