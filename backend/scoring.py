"""Threat correlation and scoring engine.

ThreatLens scoring is a deterministic, explainable heuristic, NOT a trained
ML model and not a calibrated probability. It aggregates two independent
reputation signals with a fixed 60/40 weighting:

  Threat Score = 0.60 * VT detection ratio + 0.40 * AbuseIPDB confidence

- VT score: proportion of (malicious + suspicious) verdicts among all
  usable engine verdicts (malicious + suspicious + undetected + harmless).
- AbuseIPDB score: its abuse confidence score (0-100).
- If only one source is usable, its weight is renormalized to 100%.
- Missing evidence is never evidence of safety: if no source has usable
  evidence, status is UNKNOWN and the threat score is null.

Risk classification: 80-100 CRITICAL, 60-79 HIGH, 40-59 MEDIUM, 0-39 LOW,
no usable evidence -> UNKNOWN. LOW means "limited indicators found in the
available data", never "proof of safety".
"""
from __future__ import annotations

from typing import Any

VT_WEIGHT = 0.60
ABUSE_WEIGHT = 0.40

RISK_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def vt_score(vt_data: dict[str, Any] | None) -> float | None:
    if not vt_data:
        return None
    total = int(vt_data.get("total_engines") or 0)
    if total <= 0:
        return None
    return (int(vt_data.get("detections") or 0) / total) * 100.0


def abuse_score(abuse_data: dict[str, Any] | None) -> float | None:
    if not abuse_data:
        return None
    conf = abuse_data.get("abuse_confidence")
    if conf is None:
        return None
    return float(conf)


def classify_risk(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def compute_scores(vt_data, abuse_data) -> dict[str, Any]:
    """Compute the unified score and a human-readable explanation."""
    vt = vt_score(vt_data)
    abuse = abuse_score(abuse_data)

    vt_usable = vt is not None
    abuse_usable = abuse is not None

    if vt_usable and abuse_usable:
        unified = vt * VT_WEIGHT + abuse * ABUSE_WEIGHT
        status = "complete"
        weights = {"virustotal": 0.60, "abuseipdb": 0.40}
    elif vt_usable:
        unified = vt
        status = "partial"
        weights = {"virustotal": 1.0, "abuseipdb": 0.0}
    elif abuse_usable:
        unified = abuse
        status = "partial"
        weights = {"virustotal": 0.0, "abuseipdb": 1.0}
    else:
        return {
            "analysis_status": "unknown",
            "threat_score": None,
            "risk_level": "UNKNOWN",
            "vt_score": None,
            "abuse_score": None,
            "weights": {},
            "explanation": (
                "No usable intelligence was returned from any provider, so no "
                "threat score can be assigned. Missing evidence is not "
                "evidence of safety."
            ),
        }

    score = round(min(100.0, max(0.0, unified)))
    risk = classify_risk(score)

    parts = []
    if vt_usable:
        d = int(vt_data["detections"])
        t = int(vt_data["total_engines"])
        parts.append(
            f"VirusTotal: {d} of {t} engine verdicts flag the indicator as "
            f"malicious or suspicious -> VT score {vt:.1f}/100 "
            f"(weighted {weights['virustotal']:.0%})."
        )
    else:
        parts.append(
            "VirusTotal: no usable engine analysis available (missing evidence "
            "is not treated as safety)."
        )
    if abuse_usable:
        parts.append(
            f"AbuseIPDB: abuse confidence score {abuse:.0f}/100 with "
            f"{int(abuse_data.get('total_reports') or 0)} total reports "
            f"(weighted {weights['abuseipdb']:.0%})."
        )
    elif abuse_data is not None:
        parts.append("AbuseIPDB: no usable reputation data returned.")
    else:
        parts.append("AbuseIPDB: not applicable for this indicator type.")

    explanation = (
        f"Unified threat score {score}/100 ({risk}) = "
        + "; ".join(parts)
        + " This is a deterministic heuristic, not a calibrated probability."
    )

    return {
        "analysis_status": status,
        "threat_score": score,
        "risk_level": risk,
        "vt_score": round(vt, 1) if vt_usable else None,
        "abuse_score": round(abuse, 1) if abuse_usable else None,
        "weights": weights,
        "explanation": explanation,
    }


def recommended_actions(risk_level: str, indicator_type: str) -> list[str]:
    """Conservative, evidence-aligned defensive recommendations."""
    if risk_level == "UNKNOWN":
        return [
            "Insufficient intelligence: do not treat the indicator as safe.",
            "Enrich from additional sources before allowing or blocking.",
            "Monitor for further intelligence updates on this indicator.",
        ]
    if risk_level == "CRITICAL":
        return [
            "Block the indicator at the perimeter (firewall, proxy, DNS filter).",
            "Search logs for existing traffic or downloads tied to this indicator.",
            "Escalate to incident response and preserve relevant evidence.",
        ]
    if risk_level == "HIGH":
        return [
            "Restrict or block access to the indicator where feasible.",
            "Review logs for interactions with the indicator over the past 90 days.",
            "Increase monitoring priority on the affected network segment.",
        ]
    if risk_level == "MEDIUM":
        return [
            "Allow but monitor; alert on repeated interactions.",
            "Verify business need for any contact with this indicator.",
        ]
    # LOW
    return [
        "Limited indicators were found in available data; this is not proof of safety.",
        "Continue routine monitoring; no immediate containment required.",
    ]
