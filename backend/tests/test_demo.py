from backend import demo_data


def test_all_fixture_indicators_valid():
    from backend.validation import validate_indicator
    for ind in (
        demo_data.LOW_RISK_IP,
        demo_data.HIGH_RISK_IP,
        demo_data.CRITICAL_RISK_IP,
        demo_data.PARTIAL_IP,
        demo_data.UNKNOWN_IP,
        demo_data.SUSPICIOUS_DOMAIN,
        demo_data.MALICIOUS_HASH,
    ):
        v = validate_indicator(ind)
        assert v.value == ind.lower() or v.value == ind


def test_fixture_types():
    assert demo_data.demo_fixture(demo_data.CRITICAL_RISK_IP, "ip")["virustotal"].usable
    assert demo_data.demo_fixture(demo_data.SUSPICIOUS_DOMAIN, "domain")["abuseipdb"] is None
    assert demo_data.demo_fixture(demo_data.MALICIOUS_HASH, "md5")["abuseipdb"] is None


def test_fallback_deterministic():
    a = demo_data.demo_fixture("203.0.113.200", "ip")
    b = demo_data.demo_fixture("203.0.113.200", "ip")
    assert a["virustotal"].data == b["virustotal"].data
    assert a["abuseipdb"].data == b["abuseipdb"].data


def test_demo_note_labels_synthetic():
    assert "synthetic" in demo_data.DEMO_NOTE.lower()
    assert "DEMO MODE" in demo_data.DEMO_NOTE
