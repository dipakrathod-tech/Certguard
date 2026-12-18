from __future__ import annotations

import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Literal, Protocol

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

AcmeOrderStatus = Literal["pending", "ready", "processing", "valid", "invalid"]
AcmeAuthorizationStatus = Literal[
    "pending", "valid", "invalid", "deactivated", "expired", "revoked"
]
AcmeChallengeStatus = Literal["pending", "processing", "valid", "invalid"]

_DELTA_SECONDS_RE = re.compile(r"[+-]?\d+(?:\.\d+)?")
_RFC3339_RE = re.compile(
    r"^(?P<head>\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<frac>\d+))?"
    r"(?P<tz>[Zz]|[+-]\d{2}:\d{2})$"
)


@dataclass(frozen=True, slots=True)
class AcmeSubproblem:
    error_type: str | None = None
    detail: str | None = None
    identifier: str | None = None


class AcmeError(Exception):
    """Base error for ACME client and protocol failures."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_type: str | None = None,
        detail: str | None = None,
        retry_after_seconds: float | None = None,
        subproblems: tuple[AcmeSubproblem, ...] = (),
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_type = error_type
        self.detail = detail
        self.retry_after_seconds = retry_after_seconds
        self.subproblems = tuple(subproblems)


class AcmeConfigError(AcmeError):
    """Raised when ACME client configuration or caller-supplied inputs are invalid."""


class AcmeProtocolError(AcmeError):
    """Raised when an ACME server response violates RFC 8555 expectations."""


class AcmeBadNonceError(AcmeError):
    """Raised when the ACME server rejects a request with badNonce."""


class AcmeRateLimitError(AcmeError):
    """Raised when the ACME server rejects a request due to rate limiting."""


class AcmeUnauthorizedError(AcmeError):
    """Raised when the ACME server rejects a request as unauthorized."""


class AcmeAlreadyReplacedError(AcmeError):
    """Raised when an ACME order attempts to replace an already-replaced certificate."""


class AcmeOrderInvalidError(AcmeError):
    """Raised when an ACME order enters the invalid state."""


class AcmeTransportError(AcmeError):
    """Raised when an underlying HTTP transport failure occurs."""


@dataclass(frozen=True, slots=True)
class AcmeDirectory:
    new_nonce: str
    new_account: str
    new_order: str
    revoke_cert: str | None = None
    renewal_info: str | None = None
    external_account_required: bool = False


@dataclass(frozen=True, slots=True)
class AcmeAccount:
    account_url: str
    status: str
    contacts: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AcmeOrder:
    order_url: str
    status: AcmeOrderStatus
    identifiers: tuple[str, ...]
    authorizations: tuple[str, ...]
    finalize_url: str
    certificate_url: str | None = None
    expires_at: datetime | None = None
    replaces_cert_id: str | None = None
    retry_after_seconds: float | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class AcmeChallenge:
    identifier: str
    wildcard: bool
    authorization_url: str
    authorization_status: AcmeAuthorizationStatus
    challenge_url: str
    challenge_type: str
    token: str
    dns_record_name: str
    dns_record_value: str
    status: AcmeChallengeStatus
    retry_after_seconds: float | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class AcmeChallengeResponse:
    challenge_url: str
    status: AcmeChallengeStatus
    retry_after_seconds: float | None = None
    error: str | None = None


def generate_account_key_pem() -> bytes:
    """Generate an unencrypted PKCS#8 PEM ECDSA P-256 ACME account key."""
    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def parse_retry_after(
    value: str | None, *, now: datetime | None = None
) -> float | None:
    """Parse an HTTP Retry-After delta-seconds or RFC 9110 date into seconds >= 0.0."""
    if value is None or not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped:
        return None

    if _DELTA_SECONDS_RE.fullmatch(stripped) is not None:
        seconds = float(stripped)
        if not math.isfinite(seconds):
            return None
        return max(0.0, seconds)

    if now is None:
        reference = datetime.now(timezone.utc)
    elif now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    else:
        reference = now.astimezone(timezone.utc)

    try:
        parsed = parsedate_to_datetime(stripped)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = parsed.astimezone(timezone.utc)

    return max(0.0, (parsed - reference).total_seconds())


def parse_rfc3339_utc(value: str | None) -> datetime | None:
    """Parse an RFC 3339 timestamp into a UTC-aware datetime; reject naive values."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise AcmeProtocolError("RFC 3339 timestamp must be a string")
    stripped = value.strip()
    if not stripped:
        return None

    match = _RFC3339_RE.fullmatch(stripped)
    if match is None:
        raise AcmeProtocolError(f"invalid or naive RFC 3339 timestamp: {value!r}")

    head = match.group("head")
    frac = match.group("frac")
    tz = match.group("tz")
    normalized_tz = "+00:00" if tz in {"Z", "z"} else tz
    if frac is not None:
        normalized = f"{head}.{frac[:6].ljust(6, '0')}{normalized_tz}"
    else:
        normalized = f"{head}{normalized_tz}"

    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        raise AcmeProtocolError(f"invalid RFC 3339 timestamp: {value!r}") from None

    return parsed.astimezone(timezone.utc)


class ACMEProvider(Protocol):
    @property
    def account_url(self) -> str | None: ...

    async def create_account(
        self, contact_emails: Sequence[str], *, terms_of_service_agreed: bool = True
    ) -> AcmeAccount: ...

    async def create_order(
        self, identifiers: Sequence[str], *, replaces_cert_id: str | None = None
    ) -> AcmeOrder: ...

    async def get_challenges(self, order: AcmeOrder) -> tuple[AcmeChallenge, ...]: ...

    async def submit_challenge_ready(
        self, challenge: AcmeChallenge
    ) -> AcmeChallengeResponse: ...

    async def poll_order(self, order_url: str) -> AcmeOrder: ...

    async def finalize_order(
        self, order: AcmeOrder, csr_pem: bytes | str
    ) -> AcmeOrder: ...

    async def download_certificate(self, certificate_url: str) -> str: ...

    async def revoke_certificate(
        self, cert_pem: bytes | str, *, reason: int = 0
    ) -> None: ...


__all__ = [
    "ACMEProvider",
    "AcmeAccount",
    "AcmeAlreadyReplacedError",
    "AcmeAuthorizationStatus",
    "AcmeBadNonceError",
    "AcmeChallenge",
    "AcmeChallengeResponse",
    "AcmeChallengeStatus",
    "AcmeConfigError",
    "AcmeDirectory",
    "AcmeError",
    "AcmeOrder",
    "AcmeOrderInvalidError",
    "AcmeOrderStatus",
    "AcmeProtocolError",
    "AcmeRateLimitError",
    "AcmeSubproblem",
    "AcmeTransportError",
    "AcmeUnauthorizedError",
    "generate_account_key_pem",
    "parse_retry_after",
    "parse_rfc3339_utc",
]
