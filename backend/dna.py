"""Threat DNA fingerprinting: evidence-backed behavioral classifications.

A classification is only shown as Observed when actual provider evidence
supports it (engine categories, tags, popular threat labels, AbuseIPDB
metadata). Otherwise it is shown as Not Observed. Specific attack
behaviors are never inferred from an overall score alone, and no threat
actor campaigns, malware families, or infrastructure are invented.
"""
from __future__ import annotations

import re
from typing import Any

DNA_CATEGORIES = [
    ("SCN", "Port Scanning"),
    ("BRT", "Brute Force"),
    ("C2", "Malware C2"),
    ("RECON", "Reconnaissance"),
]

_C2_PATTERN = re.compile(r"\b(c2|command and control|botnet|botnetc2|zeus|c2server)\b", re.I)
_SCAN_PATTERN = re.compile(r"\b(port ?scan|scanning|scanner|scan activity|nmap)\b", re.I)
_BRT_PATTERN = re.compile(r"\b(brute ?force|bruteforce|password attack|credential stuffing)\b", re.I)
_RECON_PATTERN = re.compile(r"\b(recon|reconnaissance|probing|enumeration)\b", re.I)


def build_dna(vt_data: dict[str, Any] | None, abuse_data: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Return the four standard classifications with evidence status."""
    evidence_text: list[str] = []
    sources: list[str] = []

    if vt_data:
        sources.append("VirusTotal")
        if vt_data.get("popular_threat_label"):
            evidence_text.append(str(vt_data["popular_threat_label"]))
        evidence_text.extend(str(t) for t in vt_data.get("tags") or [])
        # Engine result categories can carry labels like "malicious site",
        # but the per-engine category field only holds verdict classes, so
        # rely on tags/labels for behavior mapping.

    if abuse_data:
        sources.append("AbuseIPDB")
        if abuse_data.get("usage_type"):
            evidence_text.append(str(abuse_data["usage_type"]))

    blob = " ".join(evidence_text)

    out = []
    for code, label in DNA_CATEGORIES:
        pattern = {
            "SCN": _SCAN_PATTERN,
            "BRT": _BRT_PATTERN,
            "C2": _C2_PATTERN,
            "RECON": _RECON_PATTERN,
        }[code]
        m = pattern.search(blob)
        entry: dict[str, Any] = {
            "code": code,
            "label": label,
            "status": "Observed" if m else "Not Observed",
            "basis": None,
        }
        if m:
            entry["basis"] = (
                f"Provider evidence matches '{m.group(0)}' "
                f"(from {' + '.join(sources) if sources else 'providers'})."
            )
        out.append(entry)
    return out
