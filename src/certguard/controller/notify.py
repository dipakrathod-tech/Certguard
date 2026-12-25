from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

WEBHOOK_URL_CONTEXT = b"certguard:notify:webhook-url"


def validate_webhook_url(raw_url: str) -> str:
    """Validate an operator-configured HTTP(S) webhook URL."""
    if not isinstance(raw_url, str):
        raise TypeError("webhook_url must be a string")
    cleaned = raw_url.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError("webhook_url must not be blank or contain whitespace")
    parts = urlsplit(cleaned)
    try:
        hostname = parts.hostname
        _ = parts.port
    except ValueError as exc:
        raise ValueError("webhook_url must be a valid http or https URL") from exc
    if parts.scheme not in {"http", "https"} or not hostname:
        raise ValueError("webhook_url must be a valid http or https URL")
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
        except httpx.HTTPError as exc:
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
