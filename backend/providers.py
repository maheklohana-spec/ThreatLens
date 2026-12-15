"""Threat-intel provider integrations (VirusTotal, AbuseIPDB).

Rules honored here:
- Credentials come only from environment variables.
- Passive reputation lookups only; the submitted indicator is never
  probed or connected to.
- All outbound calls have a hard timeout.
- Rate limits and provider errors are surfaced, never bypassed.
- Credentials are never logged or included in any response.
"""
from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass, field
from typing import Any

import httpx

VIRUSTOTAL_BASE = "https://www.virustotal.com/api/v3"
ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"
PROVIDER_TIMEOUT = 15.0  # seconds


@dataclass
class ProviderResult:
    """Result of one provider lookup, or the reason it is unusable."""
    status: str  # 'ok' | 'not_found' | 'no_data' | 'not_applicable' | 'error:<reason>'
    data: dict[str, Any] | None = None
    reason: str | None = None

    @property
    def usable(self) -> bool:
        return self.status == "ok"


class ProviderError(Exception):
    def __init__(self, reason: str, status: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.status = status


def _getenv(name: str) -> str:
    value = (os.environ.get(name) or "").strip()
    return value


def vt_api_key() -> str:
    return _getenv("VIRUSTOTAL_API_KEY")


def abuse_api_key() -> str:
    return _getenv("ABUSEIPDB_API_KEY")


def _error_from_response(resp: httpx.Response, provider: str) -> ProviderError:
    if resp.status_code == 401 or resp.status_code == 403:
        return ProviderError("invalid_credentials", "error:invalid_credentials")
    if resp.status_code == 404:
        return ProviderError("not_found", "not_found")
    if resp.status_code == 429:
        return ProviderError("rate_limited", "error:rate_limited")
    return ProviderError(
        f"unexpected_status_{resp.status_code}",
        f"error:provider_status_{resp.status_code}",
    )


async def _get_json(
    client: httpx.AsyncClient,
    url: str,
    headers: dict[str, str],
    provider: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    try:
        resp = await client.get(url, headers=headers, params=params, timeout=PROVIDER_TIMEOUT)
    except httpx.TimeoutException:
        raise ProviderError("timeout", "error:timeout")
    except httpx.HTTPError:
        raise ProviderError("network_error", "error:network_error")

    if resp.status_code == 200:
        try:
            body = resp.json()
        except ValueError:
            raise ProviderError("invalid_response", "error:invalid_response")
        if not isinstance(body, dict):
            raise ProviderError("invalid_response", "error:invalid_response")
        return body
    raise _error_from_response(resp, provider)


# --------------------------------------------------------------------------
# VirusTotal
# --------------------------------------------------------------------------

def _vt_endpoint(indicator: str, type_: str) -> str:
    if type_ == "ip":
        return f"{VIRUSTOTAL_BASE}/ip_addresses/{indicator}"
    if type_ == "domain":
        return f"{VIRUSTOTAL_BASE}/domains/{indicator}"
    return f"{VIRUSTOTAL_BASE}/files/{indicator}"


async def virustotal_lookup(
    client: httpx.AsyncClient,
    indicator: str,
    type_: str,
) -> ProviderResult:
    """Passive reputation lookup on VirusTotal for IP, domain, or file hash."""
    key = vt_api_key()
    if not key:
        return ProviderResult(
            status="error:missing_credentials", reason="VirusTotal API key not configured"
        )
    try:
        body = await _get_json(
            client,
            _vt_endpoint(indicator, type_),
            {"x-apikey": key, "Accept": "application/json"},
            "virustotal",
        )
    except ProviderError as exc:
        return ProviderResult(status=exc.status, reason=exc.reason)

    data = body.get("data") or {}
    attrs = data.get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}

    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    undetected = int(stats.get("undetected") or 0)
    harmless = int(stats.get("harmless") or 0)

    if malicious + suspicious + undetected + harmless == 0:
        return ProviderResult(
            status="no_data", reason="VirusTotal has no engine analysis results"
        )

    # Evidence-backed categories from engine verdicts.
    categories: dict[str, int] = {}
    for engine, verdict in (attrs.get("last_analysis_results") or {}).items():
        if isinstance(verdict, dict):
            cat = (verdict.get("category") or "").strip().lower()
            if cat in ("malicious", "suspicious"):
                categories[cat] = categories.get(cat, 0) + 1

    tags = []
    if isinstance(attrs.get("tags"), list):
        tags = [str(t) for t in attrs["tags"]]

    popular_threat = ""
    ptc = attrs.get("popular_threat_classification") or {}
    if isinstance(ptc, dict) and ptc.get("suggested_threat_label"):
        popular_threat = str(ptc["suggested_threat_label"])

    return ProviderResult(
        status="ok",
        data={
            "malicious": malicious,
            "suspicious": suspicious,
            "undetected": undetected,
            "harmless": harmless,
            "total_engines": malicious + suspicious + undetected + harmless,
            "detections": malicious + suspicious,
            "reputation": attrs.get("reputation"),
            "country": attrs.get("country"),
            "asn": str(attrs["asn"]) if attrs.get("asn") is not None else None,
            "as_owner": attrs.get("as_owner"),
            "tags": tags,
            "popular_threat_label": popular_threat,
            "community_votes": {
                "harmless": (attrs.get("total_votes") or {}).get("harmless"),
                "malicious": (attrs.get("total_votes") or {}).get("malicious"),
            } if attrs.get("total_votes") else {},
        },
    )


# --------------------------------------------------------------------------
# AbuseIPDB
# --------------------------------------------------------------------------

async def abuseipdb_lookup(
    client: httpx.AsyncClient,
    indicator: str,
) -> ProviderResult:
    """Passive abuse-reputation lookup on AbuseIPDB (IPs only)."""
    key = abuse_api_key()
    if not key:
        return ProviderResult(
            status="error:missing_credentials", reason="AbuseIPDB API key not configured"
        )
    try:
        body = await _get_json(
            client,
            f"{ABUSEIPDB_BASE}/check",
            {"Key": key, "Accept": "application/json"},
            "abuseipdb",
            params={"ipAddress": indicator, "maxAgeInDays": 90},
        )
    except ProviderError as exc:
        return ProviderResult(status=exc.status, reason=exc.reason)

    data = body.get("data") or {}
    confidence = data.get("abuseConfidenceScore")
    if confidence is None:
        return ProviderResult(status="no_data", reason="AbuseIPDB returned no confidence score")

    return ProviderResult(
        status="ok",
        data={
            "abuse_confidence": int(confidence),
            "total_reports": int(data.get("totalReports") or 0),
            "num_distinct_users": int(data.get("numDistinctUsers") or 0),
            "country_code": data.get("countryCode"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "usage_type": data.get("usageType"),
            "is_tor": bool(data.get("isTor") or False),
            "is_whitelisted": bool(data.get("isWhitelisted") or False),
            "last_reported_at": data.get("lastReportedAt"),
        },
    )


async def provider_status_public() -> dict[str, Any]:
    """What the frontend may know: configured/not configured. No secrets."""
    return {
        "virustotal": {
            "configured": bool(vt_api_key()),
            "supports": ["ip", "domain", "hash"],
        },
        "abuseipdb": {
            "configured": bool(abuse_api_key()),
            "supports": ["ip"],
        },
    }
