"""SQLite persistence for scan history.

Parameterized queries only. The database file lives at
backend/threatlens.db (gitignored). No credentials are ever stored.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any

DB_DEFAULT = os.path.join(os.path.dirname(__file__), "threatlens.db")


def _db_path() -> str:
    return os.environ.get("THREATLENS_DB") or DB_DEFAULT


_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator TEXT NOT NULL,
    indicator_type TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('live','demo')),
    analyzed_at TEXT NOT NULL,
    threat_score INTEGER,
    risk_level TEXT NOT NULL,
    analysis_status TEXT NOT NULL,
    provider_status TEXT NOT NULL,
    evidence_summary TEXT NOT NULL,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_time ON scans(analyzed_at DESC);
"""


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(_db_path(), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db() -> None:
    with _lock:
        conn = _connect()
        try:
            conn.executescript(SCHEMA)
            conn.commit()
        finally:
            conn.close()


def save_scan(result: dict[str, Any]) -> int:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    provider_status = json.dumps(result.get("provider_status") or {})
    evidence_summary = "; ".join(
        f"{e.get('source')}: {e.get('detail')}"
        for e in (result.get("evidence") or [])[:5]
    ) or "No usable evidence"
    payload = dict(result)
    payload.pop("id", None)
    with _lock:
        conn = _connect()
        try:
            cur = conn.execute(
                "INSERT INTO scans (indicator, indicator_type, mode, analyzed_at, "
                "threat_score, risk_level, analysis_status, provider_status, "
                "evidence_summary, result_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    result.get("indicator"),
                    result.get("indicator_type"),
                    result.get("mode"),
                    now,
                    result.get("threat_score"),
                    result.get("risk_level"),
                    result.get("analysis_status"),
                    provider_status,
                    evidence_summary,
                    json.dumps(payload, default=str),
                ),
            )
            conn.commit()
            return int(cur.lastrowid)
        finally:
            conn.close()


def list_scans(limit: int = 50) -> list[dict[str, Any]]:
    with _lock:
        conn = _connect()
        try:
            rows = conn.execute(
                "SELECT id, indicator, indicator_type, mode, analyzed_at, "
                "threat_score, risk_level, analysis_status, evidence_summary "
                "FROM scans ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def get_scan(scan_id: int) -> dict[str, Any] | None:
    with _lock:
        conn = _connect()
        try:
            row = conn.execute(
                "SELECT * FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
            if row is None:
                return None
            d = dict(row)
            d["provider_status"] = json.loads(d.get("provider_status") or "{}")
            d["result"] = json.loads(d.pop("result_json") or "{}")
            return d
        finally:
            conn.close()
