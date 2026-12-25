from __future__ import annotations

import ipaddress
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy.exc import OperationalError, ProgrammingError

from certguard.controller.crypto import SecretBox, SecretBoxError
from certguard.controller.db.models import ControllerSettings
from certguard.controller.db.store import Store
from certguard.controller.dns.solver import DnsConfigError, validate_dns_hostname

logger = logging.getLogger(__name__)

WEBHOOK_URL_CONTEXT = b"certguard:notify:webhook-url"
FailureAlertCallback = Callable[[str, str, dict[str, Any]], Awaitable[None]]


def validate_webhook_url(raw_url: str) -> str:
    """Validate an operator-configured HTTP(S) webhook URL."""
    if not isinstance(raw_url, str):
        raise TypeError("webhook_url must be a string")
    cleaned = raw_url.strip()
    if (
        not cleaned
        or "\\" in cleaned
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
    ):
        raise ValueError("webhook_url must not be blank or contain whitespace")
    parts = urlsplit(cleaned)
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ValueError("webhook_url must be a valid http or https URL") from exc
    if parts.scheme not in {"http", "https"} or not hostname:
        raise ValueError("webhook_url must be a valid http or https URL")
    if port is not None and port == 0:
        raise ValueError("webhook_url must be a valid http or https URL")
    hostport = parts.netloc.rsplit("@", 1)[-1]
    if hostport.endswith(":"):
        raise ValueError("webhook_url must be a valid http or https URL")
    if "%" in hostname:
        raise ValueError("webhook_url must not contain an IPv6 zone identifier")
    if ":" in hostname:
        try:
            ipaddress.IPv6Address(hostname)
        except ValueError as exc:
            raise ValueError("webhook_url must be a valid http or https URL") from exc
    else:
        try:
            parsed = httpx.URL(cleaned)
            raw_host = parsed.raw_host.decode("ascii")
        except (httpx.InvalidURL, ValueError) as exc:
            raise ValueError("webhook_url must be a valid http or https URL") from exc
        if ".." in raw_host:
            raise ValueError("webhook_url must be a valid http or https URL")
        try:
            validate_dns_hostname(raw_host, field_name="webhook_url host")
        except DnsConfigError as exc:
            raise ValueError("webhook_url must be a valid http or https URL") from exc
    return cleaned


@dataclass(frozen=True, slots=True)
class WebhookResult:
    ok: bool
    status_code: int | None
    error: str | None


class WebhookNotifier:
    """Posts typed failure and test JSON alerts to a configured webhook URL."""

    def __init__(
        self,
        *,
        timeout: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._timeout = timeout
        self._transport = transport

    async def send(
        self,
        webhook_url: str,
        *,
        event_type: str,
        summary: str,
        detail: dict[str, Any] | None = None,
    ) -> WebhookResult:
        try:
            url = validate_webhook_url(webhook_url)
        except ValueError as exc:
            return WebhookResult(ok=False, status_code=None, error=str(exc))

        payload = {
            "source": "certguard",
            "event_type": event_type,
            "summary": summary,
            "detail": detail or {},
            "sent_at": datetime.now(UTC).isoformat(),
        }
        parts = urlsplit(url)
        secrets_to_redact = [url]
        if parts.query:
            secrets_to_redact.append(parts.query)
        if parts.password:
            secrets_to_redact.append(parts.password)

        def _redact(text: str) -> str:
            out = text
            for secret in secrets_to_redact:
                if secret:
                    out = out.replace(secret, "[REDACTED]")
            return out

        try:
            async with httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
                follow_redirects=False,
            ) as client:
                response = await client.post(url, json=payload)
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            return WebhookResult(
                ok=False,
                status_code=None,
                error=_redact(f"transport error: {type(exc).__name__}"),
            )

        if 200 <= response.status_code < 300:
            return WebhookResult(ok=True, status_code=response.status_code, error=None)
        return WebhookResult(
            ok=False,
            status_code=response.status_code,
            error=_redact(f"webhook returned HTTP {response.status_code}"),
        )


async def dispatch_failure_webhook(
    store: Store,
    secret_box: SecretBox | None,
    notifier: WebhookNotifier,
    *,
    event_type: str,
    summary: str,
    detail: dict[str, Any] | None = None,
) -> WebhookResult | None:
    """Decrypt the configured webhook URL (if any) and post a failure alert."""
    if secret_box is None:
        return None
    try:
        async with store.read() as session:
            row = await session.get(ControllerSettings, "default")
    except (OperationalError, ProgrammingError):
        return None
    if row is None or row.webhook_url_enc is None:
        return None
    try:
        webhook_url = secret_box.decrypt(
            row.webhook_url_enc,
            context=WEBHOOK_URL_CONTEXT,
        ).decode("utf-8")
    except (SecretBoxError, UnicodeDecodeError):
        logger.exception("failed to decrypt configured webhook URL for alert %s", event_type)
        return None
    result = await notifier.send(
        webhook_url,
        event_type=event_type,
        summary=summary,
        detail=detail,
    )
    if not result.ok:
        logger.warning(
            "failure webhook delivery failed for %s: %s",
            event_type,
            result.error,
        )
    return result
