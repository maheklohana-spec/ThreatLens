"""Original recovered count-based threat scoring formula."""

def calculate_threat_score(malicious, suspicious, abuse_confidence):
    vt_score = min(malicious * 8, 60)
    suspicious_score = min(suspicious * 5, 15)
    abuse_score = min(abuse_confidence * 0.25, 25)
    return round(vt_score + suspicious_score + abuse_score, 1)

def classify_risk(threat_score):
    if threat_score >= 80:
        return "CRITICAL"
    elif threat_score >= 60:
        return "HIGH"
    elif threat_score >= 30:
        return "SUSPICIOUS"
    return "LOW"
