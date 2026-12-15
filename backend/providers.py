"""Read-only reputation lookups; never contact the supplied indicator."""
from __future__ import annotations

import os
from urllib.parse import quote

import httpx

def _fetch(client, url, headers, params=None):
    try:
        response = client.get(url, headers=headers, params=params)
        if response.status_code == 404:
            return {"status": "not_found"}
        if response.status_code == 429:
            return {"status": "rate_limited"}
        if response.status_code != 200:
            return {"status": "unavailable"}
        body = response.json()
        return {"status": "ok", "data": body["data"]}
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return {"status": "unavailable"}

def _count(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("Invalid count")
    return value

def virustotal(client, indicator):
    key = os.getenv("VIRUSTOTAL_API_KEY")
    if not key:
        return {"status": "not_configured"}
    resource = {"ip": "ip_addresses", "domain": "domains"}.get(indicator.type, "files")
    result = _fetch(client, f"https://www.virustotal.com/api/v3/{resource}/{quote(indicator.value, safe='')}", {"x-apikey": key})
    if result["status"] != "ok":
        return result
    try:
        attrs = result["data"]["attributes"]
        stats = attrs["last_analysis_stats"]
        counts = {k: _count(stats[k]) for k in ("malicious", "suspicious", "harmless", "undetected")}
        if sum(counts.values()) == 0:
            return {"status": "no_evidence"}
        return {"status": "ok", **counts, "country": attrs.get("country"),
                "asn": attrs.get("asn"), "isp": attrs.get("as_owner")}
    except (KeyError, TypeError, ValueError, AttributeError):
        return {"status": "unavailable"}

def abuseipdb(client, indicator):
    if indicator.type != "ip":
        return {"status": "not_applicable"}
    key = os.getenv("ABUSEIPDB_API_KEY")
    if not key:
        return {"status": "not_configured"}
    result = _fetch(client, "https://api.abuseipdb.com/api/v2/check",
                    {"Key": key, "Accept": "application/json"},
                    {"ipAddress": indicator.value, "maxAgeInDays": 90})
    if result["status"] != "ok":
        return result
    try:
        data = result["data"]
        confidence = _count(data["abuseConfidenceScore"])
        if confidence > 100:
            raise ValueError("Invalid confidence")
        return {"status": "ok", "confidence": confidence,
                "country": data.get("countryCode"), "isp": data.get("isp")}
    except (KeyError, TypeError, ValueError, AttributeError):
        return {"status": "unavailable"}
