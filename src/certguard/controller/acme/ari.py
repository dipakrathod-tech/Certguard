from __future__ import annotations

import base64
import random
import re
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from types import TracebackType
from typing import Final, Self
from urllib.parse import urlparse

import httpx
from cryptography import x509

DEFAULT_RETRY_AFTER_SECONDS: Final[int] = 6 * 3600
MIN_RETRY_AFTER_SECONDS: Final[int] = 1

_CERT_ID_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
)


class AriError(Exception):
    """Base error for RFC 9773 ACME Renewal Information operations."""


class AriCertIdError(AriError):
    """Raised when a certificate or ARI certID is invalid."""


class AriProtocolError(AriError):
    """Raised when an ACME directory or ARI response violates RFC 9773."""


class AriTransportError(AriError):
    """Raised when an HTTP transport error occurs during an ARI request."""


@dataclass(frozen=True, slots=True)
class RenewalInfo:
    cert_id: str
    window_start: datetime
    window_end: datetime
    retry_after_at: datetime
    selected_renewal_at: datetime
    explanation_url: str | None = None


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _require_utc(value: datetime, *, label: str, error_cls: type[Exception]) -> datetime:
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise error_cls(f"{label} must be a timezone-aware datetime")
    return value.astimezone(timezone.utc)


def _validate_cert_id(cert_id: str) -> str:
    if not isinstance(cert_id, str) or _CERT_ID_PATTERN.fullmatch(cert_id) is None:
        raise AriCertIdError(f"invalid ARI cert_id: {cert_id!r}")
    return cert_id


def _validate_http_url(url: object, *, label: str) -> str:
    if not isinstance(url, str) or not url or any(ch.isspace() for ch in url):
        raise AriProtocolError(f"{label} must be a valid HTTP(S) URL")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise AriProtocolError(f"{label} must be a valid HTTP(S) URL")
    return url


def _parse_rfc3339_utc(value: object, *, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise AriProtocolError(f"{field} must be an RFC 3339 timestamp string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise AriProtocolError(f"{field} is not a valid RFC 3339 timestamp: {value!r}") from exc
    return _require_utc(parsed, label=field, error_cls=AriProtocolError)


def compute_cert_id(cert_pem: bytes | str) -> str:
    """Compute the RFC 9773 ARI certID for the leaf certificate in a PEM payload."""
    if isinstance(cert_pem, str):
        pem_bytes = cert_pem.encode("utf-8")
    elif isinstance(cert_pem, (bytes, bytearray)):
        pem_bytes = bytes(cert_pem)
    else:
        raise AriCertIdError("cert_pem must be bytes or str")

    try:
        cert = x509.load_pem_x509_certificate(pem_bytes)
    except (ValueError, TypeError) as exc:
        raise AriCertIdError("failed to parse PEM certificate") from exc

    try:
        aki = cert.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value
    except x509.ExtensionNotFound as exc:
        raise AriCertIdError("certificate is missing AuthorityKeyIdentifier extension") from exc

    if not aki.key_identifier:
        raise AriCertIdError("AuthorityKeyIdentifier extension is missing key_identifier")

    serial = cert.serial_number
    if serial < 0:
        raise AriCertIdError("certificate serial number must be non-negative")

    serial_length = (serial.bit_length() + 8) // 8
    serial_bytes = serial.to_bytes(serial_length, byteorder="big", signed=True)
    return f"{_b64url_nopad(aki.key_identifier)}.{_b64url_nopad(serial_bytes)}"


def choose_renewal_time(
    window_start: datetime,
    window_end: datetime,
    *,
    rng: random.Random | None = None,
) -> datetime:
    """Select a uniform random UTC renewal time within [window_start, window_end]."""
    start_utc = _require_utc(
        window_start,
        label="window_start",
        error_cls=AriProtocolError,
    )
    end_utc = _require_utc(
        window_end,
        label="window_end",
        error_cls=AriProtocolError,
    )
    if end_utc < start_utc:
        raise AriProtocolError("window_end must be greater than or equal to window_start")

    delta = end_utc - start_utc
    total_us = (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds
    if total_us == 0:
        return start_utc

    chooser = rng if rng is not None else random.SystemRandom()
    offset_us = chooser.randint(0, total_us)
    return start_utc + timedelta(microseconds=offset_us)


def parse_retry_after_at(header_value: str | None, *, now: datetime) -> datetime:
    """Parse an HTTP Retry-After header into a clamped UTC timestamp."""
    now_utc = _require_utc(now, label="now", error_cls=ValueError)
    min_retry = now_utc + timedelta(seconds=MIN_RETRY_AFTER_SECONDS)
    default_retry = now_utc + timedelta(seconds=DEFAULT_RETRY_AFTER_SECONDS)

    if header_value is None:
        return default_retry
    raw = header_value.strip()
    if not raw:
        return default_retry

    candidate: datetime | None = None
    if raw.isascii() and raw.isdigit():
        try:
            candidate = now_utc + timedelta(seconds=int(raw))
        except OverflowError:
            return default_retry
    else:
        try:
            parsed = parsedate_to_datetime(raw)
        except (TypeError, ValueError, OverflowError, IndexError):
            return default_retry
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return default_retry
        candidate = parsed.astimezone(timezone.utc)

    return max(candidate, min_retry)


class AriClient:
    """Async client for RFC 9773 ACME Renewal Information queries."""

    def __init__(
        self,
        *,
        ssl_context: ssl.SSLContext | None = None,
        timeout: float = 15.0,
        http_client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
        rng: random.Random | None = None,
        user_agent: str = "Certguard/0.1.0",
    ) -> None:
        if http_client is not None and (ssl_context is not None or transport is not None):
            raise ValueError(
                "http_client cannot be combined with ssl_context or transport"
            )

        if http_client is not None:
            self._client = http_client
            self._owns_client = False
        else:
            verify: ssl.SSLContext | bool = (
                ssl_context if ssl_context is not None else True
            )
            self._client = httpx.AsyncClient(
                verify=verify,
                timeout=timeout,
                transport=transport,
                headers={"User-Agent": user_agent},
            )
            self._owns_client = True

        self._clock: Callable[[], datetime] = (
            clock if clock is not None else lambda: datetime.now(timezone.utc)
        )
        self._rng = rng
        self._renewal_info_urls: dict[str, str] = {}

    async def _get_json_object(self, url: str, *, label: str) -> tuple[dict[str, object], httpx.Headers]:
        try:
            response = await self._client.get(url)
        except httpx.HTTPError as exc:
            raise AriTransportError(f"{label} request failed: {exc}") from exc

        if response.status_code != 200:
            raise AriProtocolError(
                f"{label} returned HTTP {response.status_code}, expected 200"
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise AriProtocolError(f"{label} response is not valid JSON") from exc

        if not isinstance(payload, dict):
            raise AriProtocolError(f"{label} response must be a JSON object")

        return payload, response.headers

    async def _get_renewal_info_url(self, directory_url: str) -> str:
        cached = self._renewal_info_urls.get(directory_url)
        if cached is not None:
            return cached

        _validate_http_url(directory_url, label="directory_url")
        directory, _ = await self._get_json_object(directory_url, label="ACME directory")
        renewal_info_url = _validate_http_url(
            directory.get("renewalInfo"),
            label="directory renewalInfo URL",
        )
        self._renewal_info_urls[directory_url] = renewal_info_url
        return renewal_info_url

    async def get_renewal_info(self, directory_url: str, cert_id: str) -> RenewalInfo:
        """Fetch and validate RFC 9773 renewal info for cert_id."""
        _validate_cert_id(cert_id)
        renewal_info_url = await self._get_renewal_info_url(directory_url)
        endpoint = f"{renewal_info_url.rstrip('/')}/{cert_id}"
        payload, headers = await self._get_json_object(endpoint, label="ARI renewalInfo")

        suggested_window = payload.get("suggestedWindow")
        if not isinstance(suggested_window, dict):
            raise AriProtocolError("ARI response is missing suggestedWindow object")

        window_start = _parse_rfc3339_utc(
            suggested_window.get("start"),
            field="suggestedWindow.start",
        )
        window_end = _parse_rfc3339_utc(
            suggested_window.get("end"),
            field="suggestedWindow.end",
        )

        raw_explanation_url = payload.get("explanationURL")
        if raw_explanation_url is not None and not isinstance(raw_explanation_url, str):
            raise AriProtocolError("explanationURL must be a string when present")

        now = _require_utc(self._clock(), label="clock()", error_cls=AriProtocolError)
        retry_after_at = parse_retry_after_at(headers.get("Retry-After"), now=now)
        selected_renewal_at = choose_renewal_time(
            window_start,
            window_end,
            rng=self._rng,
        )

        return RenewalInfo(
            cert_id=cert_id,
            window_start=window_start,
            window_end=window_end,
            retry_after_at=retry_after_at,
            selected_renewal_at=selected_renewal_at,
            explanation_url=raw_explanation_url,
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        await self.aclose()
