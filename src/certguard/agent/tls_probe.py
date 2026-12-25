from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import math
import re
import ssl
import time
from collections.abc import Awaitable, Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class TlsProbeResult:
    """Verified live TLS handshake result."""

    leaf_fingerprint_sha256: str
    not_before: datetime
    not_after: datetime
    sans: tuple[str, ...]
    attempts: int
    connected_host: str


class TlsProbeError(Exception):
    """Raised when live TLS verification fails across the bounded retry window."""

    def __init__(self, message: str, *, attempts: int, last_error: str) -> None:
        super().__init__(message)
        self.attempts = attempts
        self.last_error = last_error


def map_probe_connect_host(listen_address: str) -> str:
    """Map wildcard bind addresses to loopback hosts for local TCP probing."""
    host = listen_address.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or any(ch.isspace() for ch in host):
        raise ValueError("listen_address must be a non-empty host or IP address")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host
    if ip.is_unspecified:
        return "127.0.0.1" if ip.version == 4 else "::1"
    return host


def _normalize_hostname(value: str) -> str:
    cleaned = value.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        inner = cleaned[1:-1]
        try:
            ip = ipaddress.ip_address(inner)
        except ValueError:
            pass
        else:
            if ip.version == 6:
                cleaned = inner
    cleaned = cleaned.rstrip(".").lower()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"invalid hostname or identifier: {value!r}")
    return cleaned


def _dns_pattern_matches(pattern: str, hostname: str) -> bool:
    norm_pattern = pattern.strip().rstrip(".").lower()
    if not norm_pattern:
        return False
    if norm_pattern == hostname:
        return True
    if norm_pattern.startswith("*."):
        suffix = norm_pattern[2:]
        if "." not in suffix or not hostname.endswith(f".{suffix}"):
            return False
        left_label = hostname[: -(len(suffix) + 1)]
        return bool(left_label) and "." not in left_label
    return False


def cert_matches_hostname(cert: x509.Certificate, hostname: str) -> bool:
    """Check whether a certificate's SubjectAlternativeName covers hostname."""
    target = _normalize_hostname(hostname)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False

    try:
        target_ip = ipaddress.ip_address(target)
    except ValueError:
        target_ip = None

    if target_ip is not None:
        return target_ip in san.get_values_for_type(x509.IPAddress)

    for dns_name in san.get_values_for_type(x509.DNSName):
        if _dns_pattern_matches(dns_name, target):
            return True
    return False


def _extract_sans(cert: x509.Certificate) -> tuple[str, ...]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return ()
    dns_names = tuple(san.get_values_for_type(x509.DNSName))
    ip_names = tuple(str(addr) for addr in san.get_values_for_type(x509.IPAddress))
    return dns_names + ip_names


def _validate_positive_finite(value: float, label: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{label} must be a positive finite number")
    return float(value)


def _validate_non_negative_finite(value: float, label: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError(f"{label} must be a non-negative finite number")
    return float(value)


def _normalize_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("clock() must return a timezone-aware datetime")
    return value.astimezone(UTC)


async def _single_probe_attempt(
    *,
    connect_host: str,
    listen_port: int,
    sni_hostname: str,
    expected_fp: str,
    required_identifiers: tuple[str, ...],
    ssl_ctx: ssl.SSLContext,
    attempt_timeout: float,
    now: datetime,
) -> tuple[str, datetime, datetime, tuple[str, ...]]:
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host=connect_host,
                port=listen_port,
                ssl=ssl_ctx,
                server_hostname=sni_hostname,
            ),
            timeout=attempt_timeout,
        )
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is None:
            raise ValueError("TLS handshake did not expose an SSLObject")
        der_cert = ssl_obj.getpeercert(binary_form=True)
        if not isinstance(der_cert, bytes) or not der_cert:
            raise ValueError("server did not present a leaf TLS certificate")
    finally:
        if writer is not None:
            writer.close()
            with suppress(OSError, ssl.SSLError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)

    actual_fp = hashlib.sha256(der_cert).hexdigest()
    cert = x509.load_der_x509_certificate(der_cert)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    if not (not_before <= now < not_after):
        raise ValueError(
            f"certificate is outside its validity window ({not_before.isoformat()} to {not_after.isoformat()})"
        )

    for identifier in required_identifiers:
        if not cert_matches_hostname(cert, identifier):
            raise ValueError(f"certificate SAN does not cover {identifier!r}")

    if actual_fp != expected_fp:
        raise ValueError(
            f"leaf fingerprint mismatch: expected {expected_fp}, got {actual_fp}"
        )

    return actual_fp, not_before, not_after, _extract_sans(cert)


async def probe_tls(
    listen_address: str,
    listen_port: int,
    sni_hostname: str,
    expected_fingerprint_sha256: str,
    *,
    expected_identifiers: Sequence[str] = (),
    trust_ssl_context: ssl.SSLContext | None = None,
    timeout_seconds: float = 10.0,
    initial_backoff_seconds: float = 0.05,
    max_backoff_seconds: float = 0.5,
    clock: Callable[[], datetime] | None = None,
    sleep: Callable[[float], Awaitable[None]] | None = None,
) -> TlsProbeResult:
    """Open fresh TLS connections with bounded backoff until the expected cert is served."""
    connect_host = map_probe_connect_host(listen_address)
    if (
        isinstance(listen_port, bool)
        or not isinstance(listen_port, int)
        or not (1 <= listen_port <= 65535)
    ):
        raise ValueError("listen_port must be an integer between 1 and 65535")

    normalized_sni = _normalize_hostname(sni_hostname)
    expected_fp = expected_fingerprint_sha256.strip().lower()
    if _SHA256_HEX_RE.fullmatch(expected_fp) is None:
        raise ValueError("expected_fingerprint_sha256 must be a 64-character hex SHA-256")

    timeout = _validate_positive_finite(timeout_seconds, "timeout_seconds")
    delay = _validate_non_negative_finite(initial_backoff_seconds, "initial_backoff_seconds")
    max_delay = _validate_non_negative_finite(max_backoff_seconds, "max_backoff_seconds")
    if max_delay < delay:
        raise ValueError("max_backoff_seconds must be >= initial_backoff_seconds")

    required_identifiers = tuple(
        dict.fromkeys([normalized_sni, *(_normalize_hostname(item) for item in expected_identifiers)])
    )
    ssl_ctx = (
        trust_ssl_context
        if trust_ssl_context is not None
        else ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    )
    now_fn = clock if clock is not None else lambda: datetime.now(UTC)
    sleep_fn = sleep if sleep is not None else asyncio.sleep

    deadline = time.monotonic() + timeout
    attempts = 0
    last_error = "no probe attempt executed"

    while True:
        remaining = deadline - time.monotonic()
        if attempts > 0 and remaining <= 0:
            break
        attempt_timeout = max(0.05, min(remaining if remaining > 0 else timeout, timeout))
        attempts += 1
        try:
            fp, not_before, not_after, sans = await _single_probe_attempt(
                connect_host=connect_host,
                listen_port=listen_port,
                sni_hostname=normalized_sni,
                expected_fp=expected_fp,
                required_identifiers=required_identifiers,
                ssl_ctx=ssl_ctx,
                attempt_timeout=attempt_timeout,
                now=_normalize_utc(now_fn()),
            )
            return TlsProbeResult(
                leaf_fingerprint_sha256=fp,
                not_before=not_before,
                not_after=not_after,
                sans=sans,
                attempts=attempts,
                connected_host=connect_host,
            )
        except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
            last_error = str(exc) or type(exc).__name__

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        wait_seconds = min(delay, remaining)
        if wait_seconds > 0:
            await sleep_fn(wait_seconds)
        delay = min(max(delay * 2.0, 0.01) if delay > 0 else 0.0, max_delay)

    raise TlsProbeError(
        f"TLS probe to {connect_host}:{listen_port} (SNI {normalized_sni}) failed after "
        f"{attempts} attempts: {last_error}",
        attempts=attempts,
        last_error=last_error,
    )
