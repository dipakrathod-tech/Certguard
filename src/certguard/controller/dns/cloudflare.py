from __future__ import annotations

import math
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, Self
from urllib.parse import urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from certguard.controller.dns.solver import (
    ChallengeSolver,
    DnsApiError,
    DnsConfigError,
    DnsRecordRef,
    normalize_dns_name,
    unquote_txt_value,
)

DEFAULT_CLOUDFLARE_API_URL = "https://api.cloudflare.com/client/v4"
_RECORD_NOT_FOUND_CODE = 81044
_LIST_PER_PAGE = 100


def _validate_base_url(base_url: str) -> str:
    if not isinstance(base_url, str):
        raise DnsConfigError("base_url must be a string")
    stripped = base_url.strip().rstrip("/")
    if not stripped or any(ch.isspace() for ch in stripped):
        raise DnsConfigError("base_url must be a valid http(s) URL")
    parts = urlsplit(stripped)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise DnsConfigError("base_url must be a valid http(s) URL")
    if parts.query or parts.fragment:
        raise DnsConfigError("base_url must not include query parameters or fragments")
    return stripped


def _validate_positive_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise DnsConfigError(f"{name} must be a positive integer")
    return value


def _validate_positive_timeout(value: float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise DnsConfigError("timeout must be a positive finite number")
    return float(value)


def _validate_non_empty_str(value: str, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DnsConfigError(f"{name} must be a non-empty string")
    return value.strip()


def _zone_candidates(norm_name: str) -> list[str]:
    labels = norm_name.split(".")
    if len(labels) < 2:
        return []
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def _format_api_errors(payload: dict[str, Any]) -> str:
    raw_errors = payload.get("errors")
    if not isinstance(raw_errors, list) or not raw_errors:
        return "unknown error"
    parts: list[str] = []
    for item in raw_errors:
        if isinstance(item, dict):
            code = item.get("code")
            message = item.get("message")
            if code is not None and message:
                parts.append(f"{code}: {message}")
            elif message:
                parts.append(str(message))
            elif code is not None:
                parts.append(str(code))
    return "; ".join(parts) if parts else "unknown error"


def _has_error_code(payload: dict[str, Any], code: int) -> bool:
    raw_errors = payload.get("errors")
    if not isinstance(raw_errors, list):
        return False
    return any(isinstance(item, dict) and item.get("code") == code for item in raw_errors)


class CloudflareDnsSolver(ChallengeSolver):
    """Additive, idempotent Cloudflare API v4 DNS-01 challenge solver."""

    def __init__(
        self,
        api_token: str,
        *,
        zone_id: str | None = None,
        base_url: str = DEFAULT_CLOUDFLARE_API_URL,
        ttl: int = 60,
        nameservers: Sequence[str] | None = None,
        timeout: float = 15.0,
        http_client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        txt_lookup: Callable[[str], Awaitable[Sequence[str]]] | None = None,
    ) -> None:
        self._api_token = _validate_non_empty_str(api_token, "api_token")
        self._raw_token = api_token
        self._zone_id = (
            _validate_non_empty_str(zone_id, "zone_id") if zone_id is not None else None
        )
        self._base_url = _validate_base_url(base_url)
        self._ttl = _validate_positive_int(ttl, "ttl")
        self._timeout = _validate_positive_timeout(timeout)

        if nameservers is not None:
            if isinstance(nameservers, (str, bytes)):
                raise DnsConfigError("nameservers must be a sequence of server addresses")
            validated_ns = tuple(
                _validate_non_empty_str(ns, "nameserver") for ns in nameservers
            )
            if not validated_ns:
                raise DnsConfigError("nameservers must not be empty")
            self._nameservers: tuple[str, ...] | None = validated_ns
        else:
            self._nameservers = None

        if http_client is not None and transport is not None:
            raise DnsConfigError("cannot specify both http_client and transport")

        if http_client is not None:
            self._client = http_client
            self._owns_client = False
        else:
            self._client = httpx.AsyncClient(timeout=self._timeout, transport=transport)
            self._owns_client = True

        self._txt_lookup = txt_lookup
        self._zone_cache: dict[str, str] = {}

    def __repr__(self) -> str:
        return (
            f"CloudflareDnsSolver(base_url={self._base_url!r}, "
            f"zone_id={self._zone_id!r}, ttl={self._ttl!r})"
        )

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the HTTP client if this solver created it."""
        if self._owns_client:
            await self._client.aclose()

    def _redact(self, message: str) -> str:
        redacted = message.replace(self._api_token, "[REDACTED]")
        if self._raw_token and self._raw_token != self._api_token:
            redacted = redacted.replace(self._raw_token, "[REDACTED]")
        return redacted

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str | int] | None = None,
        json_body: dict[str, Any] | None = None,
        allow_not_found: bool = False,
    ) -> dict[str, Any] | None:
        url = f"{self._base_url}{path}"
        headers = {"Authorization": f"Bearer {self._api_token}"}
        try:
            response = await self._client.request(
                method,
                url,
                params=params,
                json=json_body,
                headers=headers,
                timeout=self._timeout,
            )
        except httpx.HTTPError as exc:
            raise DnsApiError(
                self._redact(
                    f"Cloudflare API {method} {path} transport error: {type(exc).__name__}"
                )
            ) from None

        if allow_not_found and response.status_code == 404:
            return None

        try:
            payload = response.json()
        except ValueError:
            raise DnsApiError(
                self._redact(
                    f"Cloudflare API {method} {path} returned invalid JSON (HTTP {response.status_code})"
                )
            ) from None

        if not isinstance(payload, dict):
            raise DnsApiError(
                f"Cloudflare API {method} {path} returned non-object JSON (HTTP {response.status_code})"
            )

        if payload.get("success") is True and response.status_code < 400:
            return payload

        if allow_not_found and _has_error_code(payload, _RECORD_NOT_FOUND_CODE):
            return None

        detail = _format_api_errors(payload)
        raise DnsApiError(
            self._redact(
                f"Cloudflare API {method} {path} failed (HTTP {response.status_code}): {detail}"
            )
        )

    async def _resolve_zone_id(self, norm_name: str) -> str:
        if self._zone_id is not None:
            return self._zone_id

        candidates = _zone_candidates(norm_name)
        if not candidates:
            raise DnsConfigError(f"cannot resolve Cloudflare zone for {norm_name!r}")

        for candidate in candidates:
            cached = self._zone_cache.get(candidate)
            if cached is not None:
                return cached

            payload = await self._request(
                "GET",
                "/zones",
                params={"name": candidate, "status": "active"},
            )
            result = payload.get("result") if payload is not None else None
            if isinstance(result, list) and result:
                zone_obj = result[0]
                if isinstance(zone_obj, dict):
                    resolved_id = zone_obj.get("id")
                    if isinstance(resolved_id, str) and resolved_id.strip():
                        clean_id = resolved_id.strip()
                        self._zone_cache[candidate] = clean_id
                        return clean_id
                raise DnsApiError(
                    f"Cloudflare zone lookup for {candidate!r} returned invalid zone object"
                )

        raise DnsApiError(f"no active Cloudflare zone found for {norm_name!r}")

    async def _find_existing_txt(
        self,
        zone_id: str,
        norm_name: str,
        record_value: str,
    ) -> DnsRecordRef | None:
        page = 1
        while True:
            payload = await self._request(
                "GET",
                f"/zones/{zone_id}/dns_records",
                params={
                    "type": "TXT",
                    "name": norm_name,
                    "per_page": _LIST_PER_PAGE,
                    "page": page,
                },
            )
            result = payload.get("result") if payload is not None else None
            if not isinstance(result, list):
                raise DnsApiError("Cloudflare DNS record list returned invalid result")

            for rec in result:
                if not isinstance(rec, dict):
                    continue
                rec_id = rec.get("id")
                content = rec.get("content")
                if (
                    isinstance(rec_id, str)
                    and rec_id
                    and isinstance(content, str)
                    and unquote_txt_value(content) == record_value
                ):
                    return DnsRecordRef(
                        zone_id=zone_id,
                        record_id=rec_id,
                        record_name=norm_name,
                        record_value=record_value,
                    )

            result_info = payload.get("result_info") if payload is not None else None
            if isinstance(result_info, dict):
                total_pages = result_info.get("total_pages")
                if (
                    isinstance(total_pages, int)
                    and not isinstance(total_pages, bool)
                    and page < total_pages
                ):
                    page += 1
                    continue
            return None

    async def present(self, record_name: str, record_value: str) -> DnsRecordRef:
        norm_name = normalize_dns_name(record_name)
        if not isinstance(record_value, str) or not record_value:
            raise DnsConfigError("record_value must be a non-empty string")

        zone_id = await self._resolve_zone_id(norm_name)
        existing = await self._find_existing_txt(zone_id, norm_name, record_value)
        if existing is not None:
            return existing

        payload = await self._request(
            "POST",
            f"/zones/{zone_id}/dns_records",
            json_body={
                "type": "TXT",
                "name": norm_name,
                "content": record_value,
                "ttl": self._ttl,
            },
        )
        result = payload.get("result") if payload is not None else None
        if not isinstance(result, dict):
            raise DnsApiError("Cloudflare DNS record create returned invalid result")
        rec_id = result.get("id")
        if not isinstance(rec_id, str) or not rec_id:
            raise DnsApiError("Cloudflare DNS record create returned missing record id")

        return DnsRecordRef(
            zone_id=zone_id,
            record_id=rec_id,
            record_name=norm_name,
            record_value=record_value,
        )

    async def _default_txt_lookup(self, norm_name: str) -> list[str]:
        resolver = dns.asyncresolver.Resolver(configure=self._nameservers is None)
        if self._nameservers is not None:
            resolver.nameservers = list(self._nameservers)
        resolver.lifetime = self._timeout
        try:
            answer = await resolver.resolve(norm_name, "TXT", lifetime=self._timeout)
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            return []
        except dns.exception.DNSException as exc:
            raise DnsApiError(f"DNS TXT lookup failed for {norm_name!r}: {exc}") from exc

        values: list[str] = []
        for rdata in answer:
            joined = b"".join(rdata.strings).decode("utf-8", errors="replace")
            values.append(joined)
        return values

    async def verify_propagation(self, record_name: str, record_value: str) -> bool:
        norm_name = normalize_dns_name(record_name)
        if not isinstance(record_value, str) or not record_value:
            raise DnsConfigError("record_value must be a non-empty string")

        raw_values = (
            await self._txt_lookup(norm_name)
            if self._txt_lookup is not None
            else await self._default_txt_lookup(norm_name)
        )
        return any(unquote_txt_value(val) == record_value for val in raw_values)

    async def cleanup(self, ref: DnsRecordRef) -> None:
        zone_id = _validate_non_empty_str(ref.zone_id, "ref.zone_id")
        record_id = _validate_non_empty_str(ref.record_id, "ref.record_id")
        await self._request(
            "DELETE",
            f"/zones/{zone_id}/dns_records/{record_id}",
            allow_not_found=True,
        )
