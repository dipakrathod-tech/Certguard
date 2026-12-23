from __future__ import annotations

import os
from pathlib import Path

import httpx

from certguard.controller.app import create_app
from certguard.controller.config import ControllerConfig
from certguard.controller.crypto import AgentCA, SecretBox
from certguard.controller.db.models import Base, ControllerSettings
from certguard.controller.db.store import Store
from certguard.controller.dns.caa import CaaQueryResponse
from certguard.controller.notify import WebhookNotifier


async def test_providers_encrypts_secrets_runs_caa_and_tests_webhook(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "prov.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    seen_hooks: list[str] = []

    def _hook_handler(request: httpx.Request) -> httpx.Response:
        seen_hooks.append(str(request.url))
        return httpx.Response(200)

    async def _dnssec_caa_resolver(_domain: str) -> CaaQueryResponse:
        return CaaQueryResponse(records=(), cname_target=None, dnssec_authenticated=True)

    cfg = ControllerConfig(database_url=f"sqlite+aiosqlite:///{db_path}", data_dir=tmp_path)
    box = SecretBox({"k1": os.urandom(32)}, "k1")
    app = create_app(
        cfg,
        store=store,
        agent_ca=AgentCA.generate(),
        secret_box=box,
        notifier=WebhookNotifier(transport=httpx.MockTransport(_hook_handler)),
        caa_resolver=_dnssec_caa_resolver,
    )
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://test") as client:
            initial = (await client.get("/api/providers")).json()
            assert initial["cloudflare_api_token_configured"] is False
            assert initial["webhook_configured"] is False

            updated = await client.put(
                "/api/providers",
                json={
                    "cloudflare_api_token": "cf-secret-token-123",
                    "cloudflare_zone_id": "zone-abc",
                    "delegated_cname_rules": [
                        {"source_suffix": "Example.COM.", "target_zone": "verify.example.net."}
                    ],
                    "caa_preflight_default_enabled": True,
                    "webhook_url": "https://hooks.example.com/alerts/cert?token=hooksecret",
                },
            )
            assert updated.status_code == 200
            body = updated.json()
            assert body["cloudflare_api_token_configured"] is True
            assert body["webhook_configured"] is True
            assert body["webhook_url_masked"] == "https://hooks.example.com/alerts/..."
            assert "cf-secret-token-123" not in updated.text
            assert "hooksecret" not in updated.text
            assert body["delegated_cname_rules"] == [
                {"source_suffix": "example.com", "target_zone": "verify.example.net"}
            ]
            assert body["solver_configured"] is True

            # Verify ciphertext stored in DB, not plaintext.
            async with store.read() as session:
                row = await session.get(ControllerSettings, "default")
                assert row is not None
                assert row.cloudflare_api_token_enc is not None
                assert "cf-secret-token-123" not in row.cloudflare_api_token_enc
                assert row.webhook_url_enc is not None
                assert "hooksecret" not in row.webhook_url_enc

            # Omitting secret keeps existing secret intact.
            partial = await client.put(
                "/api/providers",
                json={"caa_preflight_default_enabled": False},
            )
            assert partial.status_code == 200
            assert partial.json()["cloudflare_api_token_configured"] is True
            assert partial.json()["webhook_configured"] is True
            assert partial.json()["caa_preflight_default_enabled"] is False

            # Live CAA check returns RFC 8657 guidance when DNSSEC is active.
            caa = await client.post("/api/providers/caa-check", json={"identifier": "example.com"})
            assert caa.status_code == 200
            assert caa.json()["dnssec_active"] is True
            assert any("accounturi" in line for line in caa.json()["guidance"])

            # Webhook test invokes notifier without exposing URL in response.
            wh = await client.post("/api/providers/webhook/test")
            assert wh.status_code == 200
            assert wh.json()["ok"] is True
            assert "hooksecret" not in wh.text
            assert len(seen_hooks) == 1

            # Explicit null clears secret.
            cleared = await client.put("/api/providers", json={"cloudflare_api_token": None})
            assert cleared.status_code == 200
            assert cleared.json()["cloudflare_api_token_configured"] is False
            assert cleared.json()["solver_configured"] is False
    finally:
        await store.dispose()
