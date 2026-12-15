"""Indicator validation and normalization for ThreatLens.

Supports: public IPv4, public IPv6, domain names, MD5 (32 hex),
SHA-1 (40 hex), SHA-256 (64 hex). Rejects everything else, including
private/reserved IP ranges.
"""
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
    value: str  # normalized
    type: str   # 'ip' | 'domain' | 'md5' | 'sha1' | 'sha256'


class InvalidIndicator(ValueError):
    pass


def detect_hash_type(value: str) -> str:
    n = len(value)
    if n == 32:
        return "md5"
    if n == 40:
        return "sha1"
    if n == 64:
        return "sha256"
    raise InvalidIndicator(
        f"Unrecognized hash length {n}. Supported: MD5 (32), SHA-1 (40), SHA-256 (64) hex characters."
    )


def validate_indicator(raw: str) -> ValidatedIndicator:
    if not raw or not isinstance(raw, str):
        raise InvalidIndicator("Indicator is required.")

    value = raw.strip().strip("`\"'").lower()

    if not value or len(value) > 300 or any(c in value for c in " \t\r\n/\\"):
        raise InvalidIndicator(
            "Indicator must be a single IPv4/IPv6 address, domain, or file hash."
        )

    # Try IPv4 first.
    if IPV4_RE.match(value):
        try:
            ip = ipaddress.IPv4Address(value)
        except ValueError as exc:
            raise InvalidIndicator(f"Invalid IPv4 address: {exc}") from exc
        _require_public(ip, value)
        return ValidatedIndicator(value, "ip")

    # IPv6 must contain ':' and only hex/colon.
    if ":" in value and re.fullmatch(r"[0-9a-fA-F:]+", value):
        try:
            ip = ipaddress.IPv6Address(value)
        except ValueError as exc:
            raise InvalidIndicator(f"Invalid IPv6 address: {exc}") from exc
        _require_public(ip, value)
        return ValidatedIndicator(value, "ip")

    # Hash: pure hex with supported length.
    if HashPattern.fullmatch(value):
        return ValidatedIndicator(value, detect_hash_type(value))

    # Domain.
    if "." in value and DomainTotal.match(value) and all(
        DomainLabel.match(part) for part in value.split(".")
    ):
        return ValidatedIndicator(value, "domain")

    raise InvalidIndicator(
        "Indicator must be a public IP address, a valid domain name, "
        "or an MD5/SHA-1/SHA-256 hash."
    )


DOC_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),      # RFC 5737 documentation
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 documentation
    ipaddress.ip_network("203.0.113.0/24"),   # RFC 5737 documentation
    ipaddress.ip_network("2001:db8::/32"),    # RFC 3849 documentation
]


def _require_public(ip: ipaddress._BaseAddress, value: str) -> None:
    # Documentation ranges are globally allocated but unroutable; they are
    # allowed so the offline Demo Mode can use them as synthetic indicators.
    if any(ip in net for net in DOC_NETS):
        return
    if not ip.is_global or ip.is_reserved or ip.is_loopback or ip.is_link_local \
            or ip.is_multicast or ip.is_unspecified:
        raise InvalidIndicator(
            f"IP address {value} is private or reserved and cannot be analyzed."
        )


def is_ip(type_: str) -> bool:
    return type_ == "ip"
