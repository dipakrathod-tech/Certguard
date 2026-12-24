from __future__ import annotations

import json

import httpx
import pytest

from certguard.controller.notify import WebhookNotifier, validate_webhook_url


def test_validate_webhook_url_rejects_invalid_schemes_and_whitespace() -> None:
    assert validate_webhook_url("https://hooks.example.com/a?b=1") == "https://hooks.example.com/a?b=1"
    for bad in (
        "",
        "   ",
        "ftp://hooks.example.com",
        "https://hooks.example.com/a b",
        "javascript:alert(1)",
        "https://:80/hook",
        "https://:8443",
        "https://user:pass@/hook",
        "http://user:pass@",
        "https://hooks.example.com:99999/hook",
        "https://example.com/a\x7fb",
        "https://example.com:0/hook",
        "https://example.com:/hook",
        "https://a\\b/hook",
        "https://evil.com\\@ntfy.sh/secret",
        "https://xn--/hook",
        "https://1.2.3.01/hook",
        "https://\u200bexample.com/hook",
        "https://999.999.999.999/hook",
        "https://\uff0e.com/hook",
        "http://[fe80::1%25eth0]/hook",
        "https://[fe80::1%eth0]:8443/hook",
        "https://example..com/hook",
        "https://-bad.com/hook",
    ):
        with pytest.raises(ValueError):
            validate_webhook_url(bad)


async def test_webhook_notifier_converts_invalid_url_and_idna_errors_to_result() -> None:
    from unittest.mock import patch

    notifier = WebhookNotifier()
    with patch("certguard.controller.notify.validate_webhook_url", side_effect=lambda u: u):
        for bad_url in (
            "https://xn--/hook",
            "https://1.2.3.01/hook",
            "https://\u200bexample.com/hook",
            "https://999.999.999.999/hook",
            "https://\uff0e.com/hook",
        ):
            res = await notifier.send(bad_url, event_type="webhook_test", summary="Test")
            assert res.ok is False
            assert res.status_code is None
            assert res.error is not None


async def test_webhook_notifier_sends_payload_and_redacts_secret_errors() -> None:
    seen: list[dict[str, object]] = []

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(204)

    notifier = WebhookNotifier(transport=httpx.MockTransport(_ok_handler))
    res = await notifier.send(
        "https://hooks.example.com/certguard?token=supersecret",
        event_type="webhook_test",
        summary="Test alert",
        detail={"ok": True},
    )
    assert res.ok is True
    assert res.status_code == 204
    assert res.error is None
    assert len(seen) == 1
    assert seen[0]["source"] == "certguard"
    assert seen[0]["event_type"] == "webhook_test"

    def _err_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom supersecret")

    err_notifier = WebhookNotifier(transport=httpx.MockTransport(_err_handler))
    err_res = await err_notifier.send(
        "https://hooks.example.com/certguard?token=supersecret",
        event_type="webhook_test",
        summary="Test alert",
    )
    assert err_res.ok is False
    assert err_res.status_code == 500
    assert err_res.error is not None
    assert "supersecret" not in err_res.error
