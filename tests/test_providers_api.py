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
from certguard.controller.dns.cloudflare import CloudflareDnsSolver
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
            assert body["webhook_url_masked"] == "https://hooks.example.com/..."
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

            # Invalid CAA inputs return 400 rather than 502 or unhandled DNS errors.
            for bad_body in (
                {"identifier": "   "},
                {"identifier": "example.com", "ca_domain": ""},
                {"identifier": "example.com", "ca_domain": "   "},
                {"identifier": "foo..bar"},
                {"identifier": f"{'a' * 64}.example.com"},
                {"identifier": "http://example.com"},
                {"identifier": "-example.com"},
                {"identifier": "example-.com"},
                {"identifier": "a*b.example.com"},
                {"identifier": "*.*.example.com"},
                {"identifier": "evil;id.example.com"},
                {"identifier": "evil`id`.example.com"},
                {"identifier": "evil$x.example.com"},
                {"identifier": "evil|id.example.com"},
                {"identifier": "evil!x.example.com"},
                {"identifier": "a_b.example.com"},
                {"identifier": "example.com", "ca_domain": "-ca.example"},
                {"identifier": "example.com", "ca_domain": "ca-.example"},
                {"identifier": "example.com", "ca_domain": "*.letsencrypt.org"},
                {"identifier": "example.com", "ca_domain": "letsencrypt.org;id"},
                {"identifier": "example.com", "ca_domain": "ca`id`.org"},
                {"identifier": "example.com", "ca_domain": "ca$x.org"},
                {"identifier": "example.com", "ca_domain": "ca|id.org"},
                {"identifier": "example.com", "ca_domain": "ca!x.org"},
            ):
                bad_caa = await client.post("/api/providers/caa-check", json=bad_body)
                assert bad_caa.status_code == 400, f"{bad_body!r} -> {bad_caa.status_code}: {bad_caa.text}"

            caa_default_null = await client.post(
                "/api/providers/caa-check",
                json={"identifier": "example.com", "ca_domain": None},
            )
            assert caa_default_null.status_code == 200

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


async def test_providers_closes_replaced_solvers_rejects_bad_inputs_and_fails_on_undecryptable_zone_edit(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "prov_r4.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    cfg = ControllerConfig(database_url=f"sqlite+aiosqlite:///{db_path}", data_dir=tmp_path)
    box = SecretBox({"k1": os.urandom(32)}, "k1")
    app = create_app(cfg, store=store, agent_ca=AgentCA.generate(), secret_box=box)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://test"
        ) as client:
            r1 = await client.put("/api/providers", json={"cloudflare_api_token": "tok-1"})
            assert r1.status_code == 200
            s1 = app.state.solver
            assert isinstance(s1, CloudflareDnsSolver)

            r2 = await client.put("/api/providers", json={"cloudflare_api_token": "tok-2"})
            assert r2.status_code == 200
            s2 = app.state.solver
            assert isinstance(s2, CloudflareDnsSolver)
            assert s1._client.is_closed is True

            r3 = await client.put("/api/providers", json={"cloudflare_api_token": None})
            assert r3.status_code == 200
            assert s2._client.is_closed is True

            for bad_payload in (
                {"cloudflare_api_token": "tok\r\nX-Evil: 1"},
                {"cloudflare_api_token": "tok with space"},
                {"cloudflare_zone_id": "zone\r\nbad"},
                {"cloudflare_zone_id": "zone/bad"},
                {
                    "delegated_cname_rules": [
                        {"source_suffix": "*.example.com", "target_zone": "acme-verify.net"}
                    ]
                },
                {
                    "delegated_cname_rules": [
                        {"source_suffix": "foo/bar?x=1", "target_zone": "acme-verify.net"}
                    ]
                },
                {
                    "delegated_cname_rules": [
                        {"source_suffix": "example.com", "target_zone": "https://verify.net/bad"}
                    ]
                },
                {"delegated_cname_rules": None},
                {"caa_preflight_default_enabled": None},
                {"webhook_url": "https://999.999.999.999/hook"},
                {"webhook_url": "https://xn--/hook"},
            ):
                bad = await client.put("/api/providers", json=bad_payload)
                assert bad.status_code == 422, f"{bad_payload!r} -> {bad.status_code}: {bad.text}"

            ok = await client.put(
                "/api/providers",
                json={"cloudflare_api_token": "tok-ok", "cloudflare_zone_id": "zone-1"},
            )
            assert ok.status_code == 200
            live_solver = app.state.solver
            assert isinstance(live_solver, CloudflareDnsSolver)
            assert live_solver._zone_id == "zone-1"

            async with store.write() as session:
                row = await session.get(ControllerSettings, "default")
                assert row is not None
                row.cloudflare_api_token_enc = "not-valid-ciphertext"

            desync = await client.put("/api/providers", json={"cloudflare_zone_id": "zone-2"})
            assert desync.status_code == 500
            async with store.read() as session:
                row_after = await session.get(ControllerSettings, "default")
                assert row_after is not None
                assert row_after.cloudflare_zone_id == "zone-1"
            assert live_solver._zone_id == "zone-1"
            await live_solver.aclose()
    finally:
        await store.dispose()


async def test_solver_lifecycle_restart_runtime_put_clear_and_zone_edit(
    tmp_path: Path,
) -> None:
    from datetime import UTC, datetime, timedelta

    from certguard.controller.acme.provider import AcmeAccount, AcmeOrder
    from certguard.controller.db.models import (
        Agent,
        CertificatePolicy,
        CertificateRequest,
        ServerCertificateInstance,
    )
    from certguard.controller.dns.cloudflare import CloudflareDnsSolver
    from certguard.controller.dns.solver import DnsRecordRef

    class _StubAcme:
        account_url = "https://acme.test/acct/1"

        async def ensure_account(self) -> AcmeAccount:
            return AcmeAccount(account_url=self.account_url, status="valid")

        async def create_order(self, identifiers, *, replaces_cert_id=None) -> AcmeOrder:  # type: ignore[no-untyped-def]
            return AcmeOrder(
                order_url="https://acme.test/order/1",
                status="pending",
                identifiers=tuple(identifiers),
                authorizations=("https://acme.test/authz/1",),
                finalize_url="https://acme.test/finalize/1",
            )

        async def get_challenges(self, order: AcmeOrder):  # type: ignore[no-untyped-def]
            from certguard.controller.acme.provider import AcmeChallenge

            return (
                AcmeChallenge(
                    identifier="verify.example.net",
                    wildcard=False,
                    authorization_url="https://acme.test/authz/1",
                    authorization_status="pending",
                    challenge_url="https://acme.test/chall/1",
                    challenge_type="dns-01",
                    token="tok-1",
                    dns_record_name="verify.example.net",
                    dns_record_value="txt-1",
                    status="pending",
                ),
            )

        async def get_order(self, order_url: str) -> AcmeOrder:
            raise AssertionError("unexpected get_order")

        async def notify_challenge_ready(self, challenge_url: str):  # type: ignore[no-untyped-def]
            raise AssertionError("unexpected notify_challenge_ready")

        async def finalize_order(self, finalize_url: str, csr_pem: str) -> AcmeOrder:
            raise AssertionError("unexpected finalize_order")

        async def download_certificate(self, cert_url: str) -> str:
            raise AssertionError("unexpected download_certificate")

    class _RecordingSolver:
        def __init__(self) -> None:
            self.calls: list[str] = []

        async def present(self, record_name: str, record_value: str) -> DnsRecordRef:
            self.calls.append(f"present:{record_name}")
            return DnsRecordRef(
                zone_id="z1",
                record_id="r1",
                record_name=record_name,
                record_value=record_value,
            )

        async def verify_propagation(self, record_name: str, record_value: str) -> bool:
            self.calls.append(f"verify:{record_name}")
            return False

        async def cleanup(self, ref: DnsRecordRef) -> None:
            self.calls.append(f"cleanup:{ref.record_name}")

    async def _allow_caa(_domain: str) -> CaaQueryResponse:
        return CaaQueryResponse(records=(), cname_target=None, dnssec_authenticated=False)

    now = datetime.now(UTC).replace(microsecond=0)
    db_path = tmp_path / "solver_life.db"
    cfg = ControllerConfig(database_url=f"sqlite+aiosqlite:///{db_path}", data_dir=tmp_path)
    box = SecretBox({"k1": os.urandom(32)}, "k1")
    ca = AgentCA.generate()

    # 1. Clearing token must clear IssuanceLoop._solver so it stops calling the old solver.
    store = Store(cfg.database_url)
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with store.write() as session:
        session.add(
            Agent(
                id="ag-1",
                hostname="edge-1.internal",
                mtls_fingerprint="a" * 64,
                cert_not_after=now + timedelta(days=30),
                supported_adapters=["nginx"],
                created_at=now,
            )
        )
        session.add(
            CertificatePolicy(
                id="pol-1",
                identifiers=["verify.example.net"],
                ca_environment="production",
                challenge_method="dns-01",
                delegated_cname_target="verify.example.net",
                key_algorithm="ecdsa-p256",
                rekey=True,
                caa_check_enabled=True,
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            ServerCertificateInstance(
                id="inst-1",
                policy_id="pol-1",
                agent_id="ag-1",
                listen_address="127.0.0.1",
                listen_port=443,
                sni_hostname="verify.example.net",
                adapter="nginx",
                created_at=now,
                updated_at=now,
            )
        )
        await session.flush()
        session.add(
            CertificateRequest(
                id="req-1",
                instance_id="inst-1",
                generation=1,
                csr_pem="-----BEGIN CERTIFICATE REQUEST-----\nAAA\n-----END CERTIFICATE REQUEST-----\n",
                public_key_spki_sha256="b" * 64,
                submitted_by_agent_id="ag-1",
                created_at=now,
            )
        )

    old_solver = _RecordingSolver()
    app = create_app(
        cfg,
        store=store,
        agent_ca=ca,
        secret_box=box,
        acme=_StubAcme(),  # type: ignore[arg-type]
        solver=old_solver,
        caa_resolver=_allow_caa,
    )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://test"
        ) as client:
            cleared = await client.put("/api/providers", json={"cloudflare_api_token": None})
            assert cleared.status_code == 200
            assert cleared.json()["solver_configured"] is False
            await app.state.issuance_loop.run_once()
            assert old_solver.calls == []
    finally:
        await store.dispose()

    # 2. Updating zone_id when secret_box is None must not wipe app.state.solver.
    store2 = Store(cfg.database_url)
    async with store2.write() as session:
        existing = await session.get(ControllerSettings, "default")
        assert existing is not None
        existing.cloudflare_api_token_enc = box.encrypt(
            b"cf-secret", context=b"certguard:cloudflare:api-token"
        )
        existing.updated_at = now
    keep_solver = _RecordingSolver()
    app_no_box = create_app(
        cfg,
        store=store2,
        agent_ca=ca,
        secret_box=None,
        acme=_StubAcme(),  # type: ignore[arg-type]
        solver=keep_solver,
        caa_resolver=_allow_caa,
    )
    app_no_box.state.secret_box = None
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_no_box), base_url="https://test"
        ) as client:
            res = await client.put("/api/providers", json={"cloudflare_zone_id": "zone-new"})
            assert res.status_code == 200
            assert res.json()["solver_configured"] is True
            assert app_no_box.state.solver is keep_solver
    finally:
        await store2.dispose()

    # 3. Persisted token hydrated on startup creates and binds IssuanceLoop.
    store3 = Store(cfg.database_url)
    app_restart = create_app(
        cfg,
        store=store3,
        agent_ca=ca,
        secret_box=box,
        acme=_StubAcme(),  # type: ignore[arg-type]
        solver=None,
        caa_resolver=_allow_caa,
    )
    try:
        async with app_restart.router.lifespan_context(app_restart):
            assert isinstance(app_restart.state.solver, CloudflareDnsSolver)
            assert app_restart.state.issuance_loop is not None
    finally:
        await store3.dispose()

    # 4. Empty DB + acme + solver=None: runtime PUT creates and binds IssuanceLoop.
    db_rt = tmp_path / "rt.db"
    cfg_rt = ControllerConfig(database_url=f"sqlite+aiosqlite:///{db_rt}", data_dir=tmp_path)
    store4 = Store(cfg_rt.database_url)
    async with store4._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    app_rt = create_app(
        cfg_rt,
        store=store4,
        agent_ca=ca,
        secret_box=box,
        acme=_StubAcme(),  # type: ignore[arg-type]
        solver=None,
        caa_resolver=_allow_caa,
    )
    try:
        async with app_rt.router.lifespan_context(app_rt):
            assert app_rt.state.issuance_loop is None
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_rt), base_url="https://test"
            ) as client:
                put_res = await client.put(
                    "/api/providers", json={"cloudflare_api_token": "cf-runtime"}
                )
                assert put_res.status_code == 200
                assert put_res.json()["solver_configured"] is True
                assert app_rt.state.issuance_loop is not None
                assert isinstance(app_rt.state.solver, CloudflareDnsSolver)
    finally:
        await store4.dispose()


async def test_webhook_notifier_fires_on_real_failures(tmp_path: Path) -> None:
    import json
    from datetime import UTC, datetime, timedelta

    from certguard.controller.acme.provider import AcmeAccount
    from certguard.controller.db.models import (
        Agent,
        CertificatePolicy,
        CertificateRequest,
        ServerCertificateInstance,
    )
    from certguard.controller.dns.solver import DnsRecordRef
    from certguard.protocol.messages import DeploymentReported

    class _NoopAcme:
        account_url = "https://acme.test/acct/1"

        async def ensure_account(self) -> AcmeAccount:
            return AcmeAccount(account_url=self.account_url, status="valid")

    class _NoopSolver:
        async def present(self, record_name: str, record_value: str) -> DnsRecordRef:
            raise AssertionError("should not present")

        async def verify_propagation(self, record_name: str, record_value: str) -> bool:
            return False

        async def cleanup(self, ref: DnsRecordRef) -> None:
            return None

    async def _deny_caa(_domain: str) -> CaaQueryResponse:
        return CaaQueryResponse(
            records=((0, "issue", "other-ca.example"),),
            cname_target=None,
            dnssec_authenticated=False,
        )

    events: list[str] = []

    def _hook(request: httpx.Request) -> httpx.Response:
        events.append(str(json.loads(request.content.decode("utf-8"))["event_type"]))
        return httpx.Response(200)

    now = datetime.now(UTC).replace(microsecond=0)
    db_path = tmp_path / "wh_fail.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with store.write() as session:
        session.add(
            Agent(
                id="ag-1",
                hostname="edge-1.internal",
                mtls_fingerprint="a" * 64,
                cert_not_after=now + timedelta(days=30),
                supported_adapters=["nginx"],
                created_at=now,
            )
        )
        session.add(
            CertificatePolicy(
                id="pol-1",
                identifiers=["blocked.example.com"],
                ca_environment="production",
                challenge_method="dns-01",
                delegated_cname_target="verify.example.net",
                key_algorithm="ecdsa-p256",
                rekey=True,
                caa_check_enabled=True,
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            ServerCertificateInstance(
                id="inst-1",
                policy_id="pol-1",
                agent_id="ag-1",
                listen_address="127.0.0.1",
                listen_port=443,
                sni_hostname="blocked.example.com",
                adapter="nginx",
                deployment_epoch=1,
                last_attempted_epoch=0,
                created_at=now,
                updated_at=now,
            )
        )
        await session.flush()
        session.add(
            CertificateRequest(
                id="req-1",
                instance_id="inst-1",
                generation=1,
                csr_pem="-----BEGIN CERTIFICATE REQUEST-----\nAAA\n-----END CERTIFICATE REQUEST-----\n",
                public_key_spki_sha256="b" * 64,
                submitted_by_agent_id="ag-1",
                created_at=now,
            )
        )

    cfg = ControllerConfig(database_url=f"sqlite+aiosqlite:///{db_path}", data_dir=tmp_path)
    box = SecretBox({"k1": os.urandom(32)}, "k1")
    app = create_app(
        cfg,
        store=store,
        agent_ca=AgentCA.generate(),
        secret_box=box,
        acme=_NoopAcme(),  # type: ignore[arg-type]
        solver=_NoopSolver(),
        caa_resolver=_deny_caa,
        notifier=WebhookNotifier(transport=httpx.MockTransport(_hook)),
    )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://test"
        ) as client:
            res = await client.put(
                "/api/providers",
                json={"webhook_url": "https://hooks.example.com/alert"},
            )
            assert res.status_code == 200

        summary = await app.state.issuance_loop.run_once()
        assert summary.caa_blocked == 1
        assert "caa_preflight_blocked" in events

        from certguard.controller.agents.sync import handle_deployment_reported

        applied = await handle_deployment_reported(
            store,
            "ag-1",
            DeploymentReported(
                instance_id="inst-1",
                generation=1,
                deployment_epoch=1,
                outcome="rolled_back",
                logs="tls probe failed",
            ),
            on_failure=app.state.hub._on_failure,
        )
        assert applied is True
        assert "deployment_rolled_back" in events
    finally:
        await store.dispose()


async def test_hydrated_solver_starts_single_issuance_loop_task(tmp_path: Path) -> None:
    import asyncio
    from datetime import UTC, datetime, timedelta

    from certguard.controller.acme.provider import AcmeAccount, AcmeOrder
    from certguard.controller.db.models import (
        Agent,
        CertificatePolicy,
        CertificateRequest,
        ServerCertificateInstance,
    )

    class _SlowAcme:
        account_url = "https://acme.test/acct/1"

        def __init__(self) -> None:
            self.calls = 0

        async def ensure_account(self) -> AcmeAccount:
            return AcmeAccount(account_url=self.account_url, status="valid")

        async def create_order(self, identifiers, *, replaces_cert_id=None) -> AcmeOrder:  # type: ignore[no-untyped-def]
            self.calls += 1
            await asyncio.sleep(0.05)
            return AcmeOrder(
                order_url=f"https://acme.test/order/{self.calls}",
                status="pending",
                identifiers=tuple(identifiers),
                authorizations=("https://acme.test/authz/1",),
                finalize_url="https://acme.test/finalize/1",
            )

        async def get_challenges(self, order: AcmeOrder):  # type: ignore[no-untyped-def]
            return ()

    async def _allow_caa(_domain: str) -> CaaQueryResponse:
        return CaaQueryResponse(records=(), cname_target=None, dnssec_authenticated=False)

    now = datetime.now(UTC).replace(microsecond=0)
    db_path = tmp_path / "single_task.db"
    cfg = ControllerConfig(database_url=f"sqlite+aiosqlite:///{db_path}", data_dir=tmp_path)
    box = SecretBox({"k1": os.urandom(32)}, "k1")
    store = Store(cfg.database_url)
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with store.write() as session:
        session.add(
            ControllerSettings(
                id="default",
                cloudflare_api_token_enc=box.encrypt(
                    b"cf-tok", context=b"certguard:cloudflare:api-token"
                ),
                delegated_cname_rules_json=[],
                caa_preflight_default_enabled=True,
                updated_at=now,
            )
        )
        session.add(
            Agent(
                id="ag-1",
                hostname="edge-1.internal",
                mtls_fingerprint="a" * 64,
                cert_not_after=now + timedelta(days=30),
                supported_adapters=["nginx"],
                created_at=now,
            )
        )
        session.add(
            CertificatePolicy(
                id="pol-1",
                identifiers=["dup.example.com"],
                ca_environment="production",
                challenge_method="dns-01",
                delegated_cname_target="verify.example.net",
                key_algorithm="ecdsa-p256",
                rekey=True,
                caa_check_enabled=True,
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            ServerCertificateInstance(
                id="inst-1",
                policy_id="pol-1",
                agent_id="ag-1",
                listen_address="127.0.0.1",
                listen_port=443,
                sni_hostname="dup.example.com",
                adapter="nginx",
                created_at=now,
                updated_at=now,
            )
        )
        await session.flush()
        session.add(
            CertificateRequest(
                id="req-1",
                instance_id="inst-1",
                generation=1,
                csr_pem="CSR",
                public_key_spki_sha256="b" * 64,
                submitted_by_agent_id="ag-1",
                created_at=now,
            )
        )

    acme = _SlowAcme()
    app = create_app(
        cfg,
        store=store,
        agent_ca=AgentCA.generate(),
        secret_box=box,
        acme=acme,  # type: ignore[arg-type]
        solver=None,
        caa_resolver=_allow_caa,
    )
    try:
        async with app.router.lifespan_context(app):
            await asyncio.sleep(0.01)
            run_tasks = [
                t for t in asyncio.all_tasks() if "IssuanceLoop.run" in repr(t.get_coro())
            ]
            assert len(run_tasks) == 1
            await asyncio.sleep(0.1)
            assert acme.calls == 1
    finally:
        await store.dispose()
