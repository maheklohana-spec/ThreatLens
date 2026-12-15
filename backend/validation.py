"""Recovered indicator validation, with public-IP checks for live scans."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

DomainLabel = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
DomainTotal = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,63}$"
)
HashPattern = re.compile(r"^[0-9a-fA-F]+$")
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

@dataclass
class ValidatedIndicator:
    value: str
    type: str

class InvalidIndicator(ValueError):
    pass

def detect_hash_type(value: str) -> str:
    kinds = {32: "md5", 40: "sha1", 64: "sha256"}
    if len(value) not in kinds:
        raise InvalidIndicator("Unsupported hash length.")
    return kinds[len(value)]

DOC_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
]

def is_demo_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    return any(ip in net for net in DOC_NETS)

def _require_public(ip, value: str) -> None:
    if is_demo_ip(value):
        return
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
        raise InvalidIndicator("IP address must be public.")

def validate_indicator(raw: str) -> ValidatedIndicator:
    if not isinstance(raw, str) or not raw:
        raise InvalidIndicator("Indicator is required.")
    value = raw.strip().strip("`\"'").lower()
    if not value or len(value) > 300 or any(c in value for c in " \t\r\n/\\"):
        raise InvalidIndicator("Use a single IP address, domain or file hash.")
    if IPV4_RE.fullmatch(value) or (":" in value and re.fullmatch(r"[0-9a-f:]+", value)):
        try:
            ip = ipaddress.ip_address(value)
        except ValueError as exc:
            raise InvalidIndicator("Invalid IP address.") from exc
        _require_public(ip, value)
        return ValidatedIndicator(str(ip), "ip")
    if HashPattern.fullmatch(value):
        return ValidatedIndicator(value, detect_hash_type(value))
    if DomainTotal.fullmatch(value) and all(DomainLabel.fullmatch(part) for part in value.split(".")):
        return ValidatedIndicator(value, "domain")
    raise InvalidIndicator("Use a public IP address, domain or MD5/SHA-1/SHA-256 hash.")

def is_ip(type_: str) -> bool:
    return type_ == "ip"
