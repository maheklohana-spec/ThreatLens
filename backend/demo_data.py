"""Offline Demo Mode fixtures.

Deterministic, clearly-synthetic data used ONLY when the user explicitly
selects Demo Mode. Zero credentials required, zero external requests made.
Fixture indicators are synthetic documentation addresses (RFC 5737 /
example domains) or the well-known EICAR test-file hash, so no real host
is implicated.

Fixture shapes mirror exactly what providers.py returns, so scoring and
DNA logic exercise the real code paths.
"""
from __future__ import annotations

from typing import Any

from .providers import ProviderResult

DEMO_NOTE = (
    "DEMO MODE: this result is synthetic fixture data for offline "
    "demonstration. It is not real intelligence and must not be used for "
    "operational decisions."
)

# Synthetic indicators (RFC 5737 documentation ranges, example domains).
LOW_RISK_IP = "203.0.113.10"
HIGH_RISK_IP = "198.51.100.24"
CRITICAL_RISK_IP = "192.0.2.66"
SUSPICIOUS_DOMAIN = "phishing-simulation.example"
MALICIOUS_HASH = "44d88612fea8a8f36de82e1278abb02f"  # MD5, EICAR test string
PARTIAL_IP = "203.0.113.55"
UNKNOWN_IP = "203.0.113.99"


def _vt(malicious: int, suspicious: int, undetected: int, harmless: int,
        tags: list[str] | None = None, label: str = "", country: str | None = None,
        asn: str | None = None, owner: str | None = None) -> ProviderResult:
    total = malicious + suspicious + undetected + harmless
    return ProviderResult(
        status="ok",
        data={
            "malicious": malicious,
            "suspicious": suspicious,
            "undetected": undetected,
            "harmless": harmless,
            "total_engines": total,
            "detections": malicious + suspicious,
            "reputation": 0,
            "country": country,
            "asn": asn,
            "as_owner": owner,
            "tags": tags or [],
            "popular_threat_label": label,
            "community_votes": {},
        },
    )


def _abuse(confidence: int, reports: int, country: str, isp: str,
           usage: str = "Data Center/Web Hosting/Transit", is_tor: bool = False,
           domain: str | None = None) -> ProviderResult:
    return ProviderResult(
        status="ok",
        data={
            "abuse_confidence": confidence,
            "total_reports": reports,
            "num_distinct_users": max(1, reports // 3),
            "country_code": country,
            "isp": isp,
            "domain": domain,
            "usage_type": usage,
            "is_tor": is_tor,
            "is_whitelisted": False,
            "last_reported_at": "2025-01-01T00:00:00+00:00",
        },
    )


def demo_fixture(indicator: str, type_: str) -> dict[str, Any]:
    """Deterministic fixture for a demo-mode indicator, by type with
    exact-match overrides."""
    if indicator == LOW_RISK_IP:
        return _fixture(
            vt=_vt(0, 0, 4, 70, country="US", asn="AS64496", owner="Example Hosting"),
            abuse=_abuse(5, 2, "US", "Example Hosting Ltd."),
        )
    if indicator == HIGH_RISK_IP:
        return _fixture(
            vt=_vt(32, 10, 36, 2, tags=["c2", "botnet"], label="heodo",
                   country="DE", asn="AS64512", owner="Example Transit"),
            abuse=_abuse(78, 412, "DE", "Example Transit GmbH",
                         usage="Fixed Line ISP", is_tor=True),
        )
    if indicator == CRITICAL_RISK_IP:
        return _fixture(
            vt=_vt(48, 6, 12, 0, tags=["botnet", "c2", "spam"], label="mirai",
                   country="NL", asn="AS64951", owner="Bulletproof Example"),
            abuse=_abuse(100, 1923, "NL", "Bulletproof Example BV",
                         usage="Commercial", is_tor=False),
        )
    if indicator == PARTIAL_IP:
        return _fixture(
            vt=ProviderResult(status="error:rate_limited",
                              reason="Simulated rate limit (demo)"),
            abuse=_abuse(62, 240, "FR", "Example Reseau SAS"),
        )
    if indicator == UNKNOWN_IP:
        return _fixture(
            vt=ProviderResult(status="not_found",
                              reason="Simulated: not present in VirusTotal dataset"),
            abuse=ProviderResult(status="no_data",
                                 reason="Simulated: no abuse records on file"),
        )
    if indicator == SUSPICIOUS_DOMAIN:
        return _fixture(
            vt=_vt(12, 9, 50, 20, tags=["phishing"],
                   label="phishing"),
            abuse=None,
        )
    if indicator == MALICIOUS_HASH:
        return _fixture(
            vt=_vt(62, 4, 8, 0, tags=["test-file", "malware"],
                   label="eicar.test"),
            abuse=None,
        )

    # Type-based deterministic fallback so any valid indicator works in demo.
    if type_ == "ip":
        return _fixture(vt=_vt(1, 0, 30, 60, country="US"), abuse=_abuse(15, 9, "US", "Example Net"))
    if type_ == "domain":
        return _fixture(vt=_vt(2, 1, 40, 40, tags=[]), abuse=None)
    return _fixture(vt=_vt(0, 0, 25, 10), abuse=None)


def _fixture(vt: ProviderResult | None, abuse: ProviderResult | None) -> dict[str, Any]:
    return {"virustotal": vt, "abuseipdb": abuse}
