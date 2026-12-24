from __future__ import annotations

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
