from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Protocol


class DnsSolverError(Exception):
    """Base error for DNS challenge solver failures."""


class DnsConfigError(DnsSolverError):
    """Raised when solver configuration or DNS inputs are invalid."""


class DnsApiError(DnsSolverError):
    """Raised when a DNS provider API request fails."""


@dataclass(frozen=True, slots=True)
class DnsRecordRef:
    """Reference to a single DNS TXT record created or matched by a solver."""

    zone_id: str
    record_id: str
    record_name: str
    record_value: str


_TXT_UNESCAPE_RE = re.compile(r'\\(["\\])')
_DNS_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_UNDERSCORE_LABEL_RE = re.compile(r"_[A-Za-z0-9](?:[A-Za-z0-9-]{0,60}[A-Za-z0-9])?")


def normalize_dns_name(name: str) -> str:
    """Normalize a DNS name to lowercase without surrounding whitespace or trailing dots."""
    if not isinstance(name, str):
        raise DnsConfigError("DNS name must be a string")
    normalized = name.strip().rstrip(".").lower()
    if not normalized:
        raise DnsConfigError("DNS name must not be empty")
    if any(ch.isspace() for ch in normalized):
        raise DnsConfigError("DNS name must not contain whitespace")
    return normalized


def validate_dns_hostname(
    name: str,
    *,
    field_name: str = "DNS name",
    allow_wildcard: bool = False,
    allow_underscore_labels: bool = False,
) -> str:
    """Normalize and validate an RFC 1123 DNS hostname (optionally with one leading wildcard)."""
    if not isinstance(name, str):
        raise DnsConfigError(f"{field_name} must be a string")
    raw = name.strip().lower()
    if raw.endswith(".."):
        raise DnsConfigError(f"{field_name} contains an empty DNS label")
    normalized = raw.removesuffix(".")
    if (
        not normalized
        or len(normalized) > 253
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) >= 127 for ch in normalized)
    ):
        raise DnsConfigError(f"{field_name} must be a non-empty DNS name")
    check_name = normalized
    if allow_wildcard and normalized.startswith("*."):
        check_name = normalized[2:]
        if not check_name:
            raise DnsConfigError(f"wildcard {field_name} must include a base domain")
    labels = check_name.split(".")
    for label in labels:
        if not label or len(label) > 63:
            raise DnsConfigError(f"{field_name} contains an invalid DNS label")
        if _DNS_LABEL_RE.fullmatch(label):
            continue
        if allow_underscore_labels and _UNDERSCORE_LABEL_RE.fullmatch(label):
            continue
        raise DnsConfigError(f"{field_name} contains an invalid DNS label")
    if all(label.isascii() and label.isdigit() for label in labels):
        try:
            ipaddress.IPv4Address(check_name)
        except ValueError as exc:
            raise DnsConfigError(f"{field_name} is not a valid IPv4 address") from exc
    return normalized


def unquote_txt_value(raw: str) -> str:
    """Strip one outer quote pair and unescape \\\" and \\\\ when quoted."""
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        inner = raw[1:-1]
        return _TXT_UNESCAPE_RE.sub(r"\1", inner)
    return raw


class ChallengeSolver(Protocol):
    """Protocol for DNS-01 challenge TXT record lifecycle operations."""

    async def present(self, record_name: str, record_value: str) -> DnsRecordRef:
        """Ensure the challenge TXT record exists without overwriting sibling records."""
        ...

    async def verify_propagation(self, record_name: str, record_value: str) -> bool:
        """Return True iff the exact challenge TXT value is visible via DNS lookup."""
        ...

    async def cleanup(self, ref: DnsRecordRef) -> None:
        """Idempotently remove only the challenge TXT record referenced by ref."""
        ...
