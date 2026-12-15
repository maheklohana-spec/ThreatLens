import pytest

from backend.validation import InvalidIndicator, validate_indicator


@pytest.mark.parametrize("value,expected", [
    ("8.8.8.8", "ip"),
    (" 1.1.1.1 ", "ip"),
    ("2001:db8:1:2:3:4:5:6", "ip"),
    ("2607:f8b0:4005:808::200e", "ip"),
    ("example.com", "domain"),
    ("sub.domain.example.org", "domain"),
    ("44d88612fea8a8f36de82e1278abb02f", "md5"),
    ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1"),
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256"),
])
def test_valid_indicators(value, expected):
    v = validate_indicator(value)
    assert v.type == expected


def test_valid_ipv4():
    v = validate_indicator("8.8.8.8")
    assert v.type == "ip" and v.value == "8.8.8.8"


def test_valid_ipv6():
    v = validate_indicator("2001:4860:4860::8888")
    assert v.type == "ip"


def test_valid_domain():
    v = validate_indicator("example.com")
    assert v.type == "domain"


def test_valid_md5():
    v = validate_indicator("44d88612fea8a8f36de82e1278abb02f")
    assert v.type == "md5"


def test_valid_sha256():
    v = validate_indicator("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert v.type == "sha256"


@pytest.mark.parametrize("value", [
    "100.64.0.1",      # shared address space, not public
    "10.0.0.1",        # private IPv4
    "192.168.1.1",     # private
    "172.16.5.4",      # private
    "127.0.0.1",       # loopback
    "169.254.1.1",     # link-local
    "224.0.0.1",       # multicast
    "0.0.0.0",         # unspecified
    "192.0.2.0/24",    # CIDR, not an address
    "fd00::1",         # private IPv6
    "::1",             # loopback
    "fe80::1",         # link-local
])
def test_private_or_reserved_rejected(value):
    with pytest.raises(InvalidIndicator):
        validate_indicator(value)


@pytest.mark.parametrize("value", [
    "999.1.1.1",
    "1.2.3",
    "abc-def-ghij",
    "not a domain",
    "-bad.example.com",
    "example",          # no TLD
    "example.123",
    "12345::1",        # invalid IPv6 group
    "44d88612fea8a8f36de82e1278abb0",        # 31 hex chars
    "44d88612fea8a8f36de82e1278abb02f2",     # 33 hex chars
    "http://example.com/path",
    "example.com/path",
    "",
    "   ",
])
def test_invalid_indicators(value):
    with pytest.raises(InvalidIndicator):
        validate_indicator(value)
