from backend.scoring import classify_risk, compute_scores, recommended_actions


def vt(detections, total):
    return {"detections": detections, "total_engines": total}


def abuse(confidence, reports=10):
    return {"abuse_confidence": confidence, "total_reports": reports}


def test_weighted_both_sources():
    r = compute_scores(vt(50, 100), abuse(50))
    assert r["analysis_status"] == "complete"
    assert r["threat_score"] == 50
    assert r["risk_level"] == "MEDIUM"


def test_weighted_60_40():
    r = compute_scores(vt(100, 100), abuse(0))
    assert r["threat_score"] == 60  # 0.6*100 + 0.4*0
    r = compute_scores(vt(0, 100), abuse(100))
    assert r["threat_score"] == 40


def test_single_vt_renormalized():
    r = compute_scores(vt(100, 100), None)
    assert r["analysis_status"] == "partial"
    assert r["threat_score"] == 100  # weight renormalized, not 60

    r = compute_scores(vt(10, 100), None)
    assert r["threat_score"] == 10


def test_single_abuse_renormalized():
    r = compute_scores(None, abuse(80))
    assert r["analysis_status"] == "partial"
    assert r["threat_score"] == 80  # not 32


def test_no_evidence_unknown():
    r = compute_scores(None, None)
    assert r["analysis_status"] == "unknown"
    assert r["threat_score"] is None
    assert r["risk_level"] == "UNKNOWN"
    assert "safety" in r["explanation"]


def test_vt_zero_engines_not_usable():
    r = compute_scores(vt(0, 0), None)
    assert r["threat_score"] is None
    assert r["risk_level"] == "UNKNOWN"


def test_score_clamped_to_0_100():
    r = compute_scores(vt(100, 100), abuse(100))
    assert r["threat_score"] == 100


def test_risk_boundaries():
    assert classify_risk(100) == "CRITICAL"
    assert classify_risk(80) == "CRITICAL"
    assert classify_risk(79.9) == "HIGH"
    assert classify_risk(60) == "HIGH"
    assert classify_risk(59.9) == "MEDIUM"
    assert classify_risk(40) == "MEDIUM"
    assert classify_risk(39.9) == "LOW"
    assert classify_risk(0) == "LOW"
    assert classify_risk(None) == "UNKNOWN"


def test_boundary_scores_via_compute():
    # 0.6*50 + 0.4*75 = 60 exactly -> HIGH
    r = compute_scores(vt(50, 100), abuse(75))
    assert r["threat_score"] == 60
    assert r["risk_level"] == "HIGH"
    # 0.6*100 + 0.4*75 = 90 -> CRITICAL
    r = compute_scores(vt(100, 100), abuse(75))
    assert r["risk_level"] == "CRITICAL"
    # 0.6*0 + 0.4*66.7 = 26.7 -> LOW
    r = compute_scores(vt(0, 100), abuse(67))
    assert r["risk_level"] == "LOW"


def test_low_is_not_safety():
    actions = recommended_actions("LOW", "ip")
    assert any("not proof of safety" in a for a in actions)


def test_unknown_actions():
    actions = recommended_actions("UNKNOWN", "ip")
    assert any("safe" in a.lower() or "do not treat" in a.lower() for a in actions)
