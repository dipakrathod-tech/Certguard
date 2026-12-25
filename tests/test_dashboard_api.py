from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock

import httpx

from certguard.controller.acme.ratelimit import compute_identifiers_hash
from certguard.controller.agents.hub import AgentHub
from certguard.controller.app import create_app
from certguard.controller.config import ControllerConfig
from certguard.controller.crypto import AgentCA, SecretBox
from certguard.controller.db.models import (
    Agent,
    AuditLog,
    Base,
    CertificateRequest,
    Challenge,
    IssuedCert,
    Order,
    RateLimitBucket,
    ServerCertificateInstance,
)
from certguard.controller.db.store import Store


async def _build_app_and_store(tmp_path: Path):
    db_path = tmp_path / "dash.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    cfg = ControllerConfig(
        database_url=f"sqlite+aiosqlite:///{db_path}",
        data_dir=tmp_path,
        public_url="https://certs.example.internal:8443",
    )
    box = SecretBox({"k1": os.urandom(32)}, "k1")
    agent_ca = AgentCA.generate()
    hub = AgentHub(store)
    hub.notify_agent = AsyncMock(return_value=True)  # type: ignore[method-assign]
    app = create_app(cfg, store=store, agent_ca=agent_ca, secret_box=box, hub=hub)
    return app, store, hub


async def test_overview_certificates_policy_instance_retry_and_override(
    tmp_path: Path,
) -> None:
    app, store, hub = await _build_app_and_store(tmp_path)
    now = datetime.now(UTC).replace(microsecond=0)
    try:
        async with store.write() as session:
            session.add(
                Agent(
                    id="ag-1",
                    hostname="edge-1.internal",
                    mtls_fingerprint="a" * 64,
                    cert_not_after=now + timedelta(days=20),
                    supported_adapters=["nginx"],
                    created_at=now,
                )
            )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://test") as client:
            # Create policy and bind instance.
            pol_resp = await client.post(
                "/api/policies",
                json={
                    "identifiers": ["API.Example.com.", "api.example.com"],
                    "ca_environment": "production",
                    "delegated_cname_target": "_acme-challenge.verify.example.net.",
                    "key_algorithm": "ecdsa-p256",
                    "rekey": True,
                    "caa_check_enabled": True,
                },
            )
            assert pol_resp.status_code == 201
            pol = pol_resp.json()
            assert pol["identifiers"] == ["api.example.com"]
            assert pol["delegated_cname_target"] == "_acme-challenge.verify.example.net"

            inst_resp = await client.post(
                "/api/certificates",
                json={
                    "policy_id": pol["id"],
                    "agent_id": "ag-1",
                    "listen_address": "127.0.0.1",
                    "listen_port": 443,
                    "sni_hostname": "api.example.com",
                    "adapter": "nginx",
                },
            )
            assert inst_resp.status_code == 201
            inst_id = inst_resp.json()["id"]
            assert inst_resp.json()["issuance_status"] == "awaiting_csr"
            assert inst_resp.json()["deployment_outcome"] is None

            # Duplicate binding fails with 409.
            dup = await client.post(
                "/api/certificates",
                json={
                    "policy_id": pol["id"],
                    "agent_id": "ag-1",
                    "listen_address": "127.0.0.1",
                    "listen_port": 443,
                    "sni_hostname": "api.example.com",
                    "adapter": "nginx",
                },
            )
            assert dup.status_code == 409

            # Retry deploy fails with 409 before an IssuedCert exists.
            early_retry = await client.post(f"/api/certificates/{inst_id}/retry-deploy")
            assert early_retry.status_code == 409

            # Override fails with 409 before a CSR exists.
            early_override = await client.put(
                f"/api/certificates/{inst_id}/rate-limit-override",
                json={"enabled": True},
            )
            assert early_override.status_code == 409

            # Seed CSR + 5 rate-limit buckets, verify override persists & clears cleanly.
            ident_hash = compute_identifiers_hash(("api.example.com",))
            async with store.write() as session:
                session.add(
                    CertificateRequest(
                        id="req-1",
                        instance_id=inst_id,
                        generation=1,
                        csr_pem="-----BEGIN CERTIFICATE REQUEST-----\nAAA\n-----END CERTIFICATE REQUEST-----\n",
                        public_key_spki_sha256="b" * 64,
                        submitted_by_agent_id="ag-1",
                        created_at=now,
                    )
                )
                for idx in range(5):
                    session.add(
                        RateLimitBucket(
                            id=f"rl-{idx}",
                            identifiers_hash=ident_hash,
                            ca_environment="production",
                            issued_at=now - timedelta(days=1, minutes=idx),
                            ari_exempt=False,
                            operator_override=False,
                        )
                    )
                session.add(
                    AuditLog(
                        id="aud-rl",
                        actor="controller:issuance_loop",
                        entity_type="server_certificate_instance",
                        entity_id=inst_id,
                        event_type="rate_limit_blocked",
                        detail_json={"request_id": "req-1", "used_count": 5, "limit": 5},
                        created_at=now + timedelta(seconds=1),
                    )
                )

            detail_rl = (await client.get(f"/api/certificates/{inst_id}")).json()
            assert detail_rl["issuance_status"] == "rate_limited"
            assert detail_rl["rate_limit"]["blocked"] is True
            assert detail_rl["rate_limit"]["override_enabled"] is False

            ov_on = await client.put(
                f"/api/certificates/{inst_id}/rate-limit-override",
                json={"enabled": True},
            )
            assert ov_on.status_code == 200
            assert ov_on.json()["override_enabled"] is True

            # Seed IssuedCert + rolled_back + later skipped_stale to verify retry-deploy and status separation.
            async with store.write() as session:
                session.add(
                    Order(
                        id="ord-1",
                        request_id="req-1",
                        order_url="https://acme.test/orders/1",
                        status="valid",
                        created_at=now + timedelta(seconds=2),
                    )
                )
                await session.flush()
                session.add(
                    Challenge(
                        id="ch-1",
                        order_id="ord-1",
                        identifier="api.example.com",
                        challenge_type="dns-01",
                        token="tok",
                        dns_record_name="_acme-challenge.verify.example.net",
                        dns_record_value="val",
                        status="valid",
                        created_at=now + timedelta(seconds=2),
                    )
                )
                session.add(
                    IssuedCert(
                        id="ic-1",
                        instance_id=inst_id,
                        order_id="ord-1",
                        cert_id="aki.ser",
                        leaf_fingerprint_sha256="c" * 64,
                        not_after=now + timedelta(days=60),
                        fullchain_pem="-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n",
                        ca_environment="production",
                        created_at=now + timedelta(seconds=3),
                    )
                )
                inst = await session.get(ServerCertificateInstance, inst_id)
                assert inst is not None
                inst.deployment_epoch = 1
                inst.last_attempted_epoch = 1
                session.add(
                    AuditLog(
                        id="aud-rb",
                        actor="agent:ag-1",
                        entity_type="server_certificate_instance",
                        entity_id=inst_id,
                        event_type="deployment_rolled_back",
                        detail_json={"generation": 1, "deployment_epoch": 1, "logs": "probe fail"},
                        created_at=now + timedelta(seconds=4),
                    )
                )
                session.add(
                    AuditLog(
                        id="aud-sk",
                        actor="agent:ag-1",
                        entity_type="server_certificate_instance",
                        entity_id=inst_id,
                        event_type="deployment_skipped_stale",
                        detail_json={"generation": 1, "deployment_epoch": 1},
                        created_at=now + timedelta(seconds=5),
                    )
                )

            # Once Order exists, override cannot be modified.
            locked_ov = await client.put(
                f"/api/certificates/{inst_id}/rate-limit-override",
                json={"enabled": False},
            )
            assert locked_ov.status_code == 409

            detail = (await client.get(f"/api/certificates/{inst_id}")).json()
            assert detail["issuance_status"] == "issued"
            assert detail["deployment_outcome"] == "rolled_back"
            assert detail["last_skipped_stale_at"] is not None
            assert detail["last_deployment_logs"] == "probe fail"
            assert len(detail["lifecycle"]) == 6

            retry = await client.post(f"/api/certificates/{inst_id}/retry-deploy")
            assert retry.status_code == 200
            assert retry.json()["deployment_epoch"] == 2
            assert retry.json()["notified"] is True
            hub.notify_agent.assert_awaited()

            # Policy issuance-field change bumps desired_generation.
            patch_resp = await client.patch(
                f"/api/policies/{pol['id']}",
                json={"key_algorithm": "rsa-2048"},
            )
            assert patch_resp.status_code == 200
            after_patch = (await client.get(f"/api/certificates/{inst_id}")).json()
            assert after_patch["desired_generation"] == 2

            ov = (await client.get("/api/overview")).json()
            assert ov["kpis"]["active_certificates"] == 1
            assert ov["kpis"]["rolled_back_count"] == 1
            assert ov["kpis"]["skipped_stale_instances"] == 1
            assert ov["kpis"]["offline_agents"] == 1
            assert len(ov["recent_activity"]) >= 5
    finally:
        await store.dispose()


async def test_agents_join_token_revoke_and_audit_pagination_export(
    tmp_path: Path,
) -> None:
    app, store, _hub = await _build_app_and_store(tmp_path)
    now = datetime.now(UTC).replace(microsecond=0)
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://test") as client:
            tok_resp = await client.post("/api/agents/join-tokens", json={"ttl_seconds": 300})
            assert tok_resp.status_code == 201
            tok = tok_resp.json()
            assert "--token-stdin" in tok["install_command"]
            assert tok["join_token"] not in tok["install_command"]

            agents_resp = (await client.get("/api/agents")).json()
            assert len(agents_resp["pending_tokens"]) == 1
            assert "token_hash" not in json.dumps(agents_resp)
            assert tok["join_token"] not in json.dumps(agents_resp)

            tok_status = (await client.get(f"/api/agents/join-tokens/{tok['token_id']}")).json()
            assert tok_status["bound_agent_id"] is None
            assert tok_status["agent_connected"] is False

            # Seed an agent and revoke it idempotently.
            async with store.write() as session:
                session.add(
                    Agent(
                        id="ag-2",
                        hostname="web-2.internal",
                        mtls_fingerprint="d" * 64,
                        cert_not_after=now + timedelta(days=30),
                        supported_adapters=["nginx"],
                        created_at=now,
                    )
                )
                for idx in range(5):
                    session.add(
                        AuditLog(
                            id=f"aud-p-{idx}",
                            actor="controller:issuance_loop",
                            entity_type="server_certificate_instance",
                            entity_id="inst-x",
                            event_type="deployment_verified" if idx % 2 else "deployment_rolled_back",
                            detail_json={"deployment_epoch": idx},
                            created_at=now + timedelta(seconds=idx),
                        )
                    )

            rev = await client.post("/api/agents/ag-2/revoke")
            assert rev.status_code == 200
            assert rev.json()["status"] == "revoked"

            # Cursor pagination returns disjoint items.
            p1 = (await client.get("/api/audit-logs?limit=3")).json()
            assert len(p1["items"]) == 3
            assert p1["next_cursor"] is not None
            p2 = (
                await client.get(f"/api/audit-logs?limit=3&cursor={p1['next_cursor']}")
            ).json()
            assert {x["id"] for x in p1["items"]}.isdisjoint(x["id"] for x in p2["items"])

            # Invalid cursor returns 400.
            bad_cur = await client.get("/api/audit-logs?cursor=not-valid-base64!")
            assert bad_cur.status_code == 400

            # Exception filter & streaming export.
            exc_page = (await client.get("/api/audit-logs?category=exceptions")).json()
            assert all(item["is_exception"] for item in exc_page["items"])

            export = await client.get("/api/audit-logs/export?category=exceptions")
            assert export.status_code == 200
            assert "attachment" in export.headers["content-disposition"]
            assert export.headers["x-certguard-truncated"] == "false"
            exported_rows = export.json()
            assert len(exported_rows) == len(exc_page["items"])
    finally:
        await store.dispose()


async def test_create_certificate_with_policy_is_atomic(tmp_path: Path) -> None:
    from sqlalchemy import select

    from certguard.controller.db.models import CertificatePolicy

    app, store, hub = await _build_app_and_store(tmp_path)
    now = datetime.now(UTC).replace(microsecond=0)
    try:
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
                Agent(
                    id="ag-revoked",
                    hostname="old-edge.internal",
                    mtls_fingerprint="b" * 64,
                    cert_not_after=now + timedelta(days=30),
                    supported_adapters=["nginx"],
                    revoked_at=now,
                    created_at=now,
                )
            )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://test"
        ) as client:
            bad_adapter = await client.post(
                "/api/certificates/with-policy",
                json={
                    "policy": {
                        "identifiers": ["orphan1.example.com"],
                        "ca_environment": "production",
                        "delegated_cname_target": "verify.example.net",
                    },
                    "agent_id": "ag-1",
                    "listen_address": "127.0.0.1",
                    "listen_port": 443,
                    "sni_hostname": "orphan1.example.com",
                    "adapter": "caddy",
                },
            )
            assert bad_adapter.status_code == 400

            revoked = await client.post(
                "/api/certificates/with-policy",
                json={
                    "policy": {
                        "identifiers": ["orphan2.example.com"],
                        "ca_environment": "production",
                        "delegated_cname_target": "verify.example.net",
                    },
                    "agent_id": "ag-revoked",
                    "listen_address": "127.0.0.1",
                    "listen_port": 443,
                    "sni_hostname": "orphan2.example.com",
                    "adapter": "nginx",
                },
            )
            assert revoked.status_code == 409

            async with store.read() as session:
                assert list((await session.execute(select(CertificatePolicy))).scalars().all()) == []

            ok = await client.post(
                "/api/certificates/with-policy",
                json={
                    "policy": {
                        "identifiers": ["good.example.com"],
                        "ca_environment": "production",
                        "delegated_cname_target": "verify.example.net",
                    },
                    "agent_id": "ag-1",
                    "listen_address": "127.0.0.1",
                    "listen_port": 443,
                    "sni_hostname": "good.example.com",
                    "adapter": "nginx",
                },
            )
            assert ok.status_code == 201
            assert ok.json()["primary_domain"] == "good.example.com"
            hub.notify_agent.assert_awaited()
    finally:
        await store.dispose()


async def test_join_token_validates_host_header_when_public_url_unset(tmp_path: Path) -> None:
    db_path = tmp_path / "host.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    cfg = ControllerConfig(
        database_url=f"sqlite+aiosqlite:///{db_path}",
        data_dir=tmp_path,
        public_url=None,
    )
    app = create_app(
        cfg,
        store=store,
        agent_ca=AgentCA.generate(),
        secret_box=SecretBox({"k1": os.urandom(32)}, "k1"),
    )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="https://test",
        ) as client:
            for bad_host in (
                "evil.example/x",
                "evil.com';id #",
                "user@evil.example",
                "evil.example?a=1",
                "evil.com:0",
                "evil.com:",
                "evil.com`id`",
                "evil.com$(id)",
                "evil.com|id",
                "evil.com&id",
                "evil.com\\path",
                "foo,bar",
                "foo%2fbar",
                "host..example.com",
                "-bad",
                "[fe80::1%eth0]:8443",
                "[fe80::1%25eth0]:8443",
                "[::1%lo0]",
                "[fe80::1%]",
                "999.999.999.999",
                "256.0.0.1:8443",
                "01.02.03.04",
                "1.2.3",
                "1.2.3.4.5",
                "12345",
            ):
                res = await client.post(
                    "/api/agents/join-tokens",
                    headers={"Host": bad_host},
                    json={"ttl_seconds": 300},
                )
                assert res.status_code == 400, f"expected 400 for Host={bad_host!r}, got {res.status_code}"

            res_sup = await client.post(
                "/api/agents/join-tokens",
                headers=[(b"host", b"example.com:\xb2")],
                json={"ttl_seconds": 300},
            )
            assert res_sup.status_code == 400, (
                f"expected 400 for latin-1 Host='example.com:\\u00b2', got {res_sup.status_code}"
            )

            from fastapi import HTTPException

            from certguard.controller.api.dashboard import _validate_host_header

            for bad_unicode_host in (
                "example.com:\u00b2",
                "example.com:\u0668\u0664\u0664\u0663",
                "example.com:\uff18\uff10",
                "[::1]:\u0668\u0664\u0664\u0663",
            ):
                try:
                    _validate_host_header(bad_unicode_host)
                except HTTPException as exc:
                    assert exc.status_code == 400
                else:
                    raise AssertionError(f"expected 400 for Host={bad_unicode_host!r}")

            agents_after_bad = (await client.get("/api/agents")).json()
            assert agents_after_bad["pending_tokens"] == []
            audits_after_bad = (await client.get("/api/audit-logs?q=join_token_created")).json()["items"]
            assert audits_after_bad == []

            good = await client.post(
                "/api/agents/join-tokens",
                headers={"Host": "certs.example.internal:8443"},
                json={"ttl_seconds": 300},
            )
            assert good.status_code == 201
            assert good.json()["controller_url"] == "https://certs.example.internal:8443"

            ipv4 = await client.post(
                "/api/agents/join-tokens",
                headers={"Host": "127.0.0.1:8443"},
                json={"ttl_seconds": 300},
            )
            assert ipv4.status_code == 201
            assert ipv4.json()["controller_url"] == "https://127.0.0.1:8443"

            ipv6 = await client.post(
                "/api/agents/join-tokens",
                headers={"Host": "[::1]:8443"},
                json={"ttl_seconds": 300},
            )
            assert ipv6.status_code == 201
            assert ipv6.json()["controller_url"] == "https://[::1]:8443"
    finally:
        await store.dispose()


async def test_provider_defaults_apply_to_policy_and_atomic_creation(tmp_path: Path) -> None:
    app, store, _hub = await _build_app_and_store(tmp_path)
    now = datetime.now(UTC).replace(microsecond=0)
    try:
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
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://test"
        ) as client:
            upd = await client.put(
                "/api/providers",
                json={
                    "caa_preflight_default_enabled": False,
                    "delegated_cname_rules": [
                        {"source_suffix": "example.com", "target_zone": "acme-verify.net"}
                    ],
                },
            )
            assert upd.status_code == 200

            pol = await client.post(
                "/api/policies",
                json={
                    "identifiers": ["api.example.com"],
                    "ca_environment": "production",
                },
            )
            assert pol.status_code == 201
            assert pol.json()["caa_check_enabled"] is False
            assert pol.json()["delegated_cname_target"] == "api-example-com.acme-verify.net"

            no_match = await client.post(
                "/api/policies",
                json={
                    "identifiers": ["api.other.org"],
                    "ca_environment": "production",
                },
            )
            assert no_match.status_code == 400

            for bad_patch in (
                {"identifiers": None},
                {"ca_environment": None},
                {"delegated_cname_target": None},
                {"key_algorithm": None},
                {"rekey": None},
                {"caa_check_enabled": None},
            ):
                patch_null = await client.patch(f"/api/policies/{pol.json()['id']}", json=bad_patch)
                assert patch_null.status_code == 422, f"{bad_patch!r} -> {patch_null.status_code}: {patch_null.text}"

            combo = await client.post(
                "/api/certificates/with-policy",
                json={
                    "policy": {
                        "identifiers": ["web.example.com"],
                        "ca_environment": "production",
                    },
                    "agent_id": "ag-1",
                    "listen_address": "127.0.0.1",
                    "listen_port": 443,
                    "sni_hostname": "web.example.com",
                    "adapter": "nginx",
                },
            )
            assert combo.status_code == 201
            assert combo.json()["caa_check_enabled"] is False
            assert combo.json()["delegated_cname_target"] == "web-example-com.acme-verify.net"

            for bad_pol in (
                {"identifiers": ["-bad.com"], "ca_environment": "production", "delegated_cname_target": "verify.acme.net"},
                {"identifiers": ["foo bar"], "ca_environment": "production", "delegated_cname_target": "verify.acme.net"},
                {"identifiers": ["https://evil.com/path"], "ca_environment": "production", "delegated_cname_target": "verify.acme.net"},
                {"identifiers": ["ok.example.com"], "ca_environment": "production", "delegated_cname_target": "https://acme.net/foo?bar=1"},
                {"identifiers": ["ok.example.com"], "ca_environment": "production", "delegated_cname_target": f"{'a' * 64}.acme-verify.net"},
            ):
                bad_res = await client.post("/api/policies", json=bad_pol)
                assert bad_res.status_code == 422, f"{bad_pol!r} -> {bad_res.status_code}: {bad_res.text}"

            multi_uncovered = await client.post(
                "/api/policies",
                json={"identifiers": ["aaa.example.com", "other.org"], "ca_environment": "production"},
            )
            assert multi_uncovered.status_code == 400

            long_domain = "payments-gateway-staging.us-east-1.internal-services.example.com"
            long_pol = await client.post(
                "/api/policies",
                json={"identifiers": [long_domain], "ca_environment": "production"},
            )
            assert long_pol.status_code == 201
            assert all(len(label) <= 63 for label in long_pol.json()["delegated_cname_target"].split("."))

            async with store.write() as session:
                inst_id = combo.json()["id"]
                session.add(
                    AuditLog(
                        id="ff" * 16,
                        actor="controller:sync",
                        entity_type="server_certificate_instance",
                        entity_id=inst_id,
                        event_type="deployment_rolled_back",
                        detail_json={"deployment_epoch": 1, "generation": 1},
                        created_at=now,
                    )
                )
                session.add(
                    AuditLog(
                        id="00" * 16,
                        actor="controller:sync",
                        entity_type="server_certificate_instance",
                        entity_id=inst_id,
                        event_type="deployment_verified",
                        detail_json={"deployment_epoch": 2, "generation": 1},
                        created_at=now,
                    )
                )
                session.add(
                    CertificateRequest(
                        id="req-tie",
                        instance_id=inst_id,
                        generation=1,
                        csr_pem="-----BEGIN CERTIFICATE REQUEST-----\nAAA\n-----END CERTIFICATE REQUEST-----\n",
                        public_key_spki_sha256="b" * 64,
                        submitted_by_agent_id="ag-1",
                        created_at=now,
                    )
                )
                session.add(
                    AuditLog(
                        id="zz" * 16,
                        actor="controller:sync",
                        entity_type="server_certificate_instance",
                        entity_id=inst_id,
                        event_type="csr_accepted",
                        detail_json={"request_id": "req-tie"},
                        created_at=now,
                    )
                )
                session.add(
                    AuditLog(
                        id="aa" * 16,
                        actor="controller:issuance",
                        entity_type="server_certificate_instance",
                        entity_id=inst_id,
                        event_type="rate_limit_blocked",
                        detail_json={"request_id": "req-tie"},
                        created_at=now,
                    )
                )
            detail_tie = await client.get(f"/api/certificates/{combo.json()['id']}")
            assert detail_tie.status_code == 200
            assert detail_tie.json()["deployment_outcome"] == "verified"
            assert detail_tie.json()["issuance_status"] == "rate_limited"
    finally:
        await store.dispose()


async def test_audit_queries_detail_json_instance_wildcards_naive_tz_and_config_count(
    tmp_path: Path,
) -> None:
    from certguard.controller.db.models import CertificatePolicy

    app, store, _hub = await _build_app_and_store(tmp_path)
    t_base = datetime(2026, 12, 25, 10, 0, 0, tzinfo=UTC)
    try:
        async with store.write() as session:
            session.add(
                Agent(
                    id="ag-1",
                    hostname="edge-1.internal",
                    mtls_fingerprint="a" * 64,
                    cert_not_after=t_base + timedelta(days=30),
                    supported_adapters=["nginx"],
                    created_at=t_base,
                )
            )
            session.add(
                CertificatePolicy(
                    id="pol-1",
                    identifiers=["api.example.com"],
                    ca_environment="production",
                    challenge_method="dns-01",
                    delegated_cname_target="verify.example.net",
                    key_algorithm="ecdsa-p256",
                    rekey=True,
                    caa_check_enabled=True,
                    created_at=t_base,
                    updated_at=t_base,
                )
            )
            session.add(
                ServerCertificateInstance(
                    id="inst-1",
                    policy_id="pol-1",
                    agent_id="ag-1",
                    listen_address="127.0.0.1",
                    listen_port=443,
                    sni_hostname="api.example.com",
                    adapter="nginx",
                    created_at=t_base,
                    updated_at=t_base,
                )
            )
            session.add(
                AuditLog(
                    id="aud-ov",
                    actor="controller:operator",
                    entity_type="rate_limit_bucket",
                    entity_id="abc123",
                    event_type="rate_limit_override_enabled",
                    detail_json={"instance_id": "inst-1"},
                    created_at=t_base + timedelta(minutes=10),
                )
            )
            session.add(
                AuditLog(
                    id="aud-ari",
                    actor="controller:ari_loop",
                    entity_type="issued_cert",
                    entity_id="cert-1",
                    event_type="ari_poll_failed",
                    detail_json={"instance_id": "inst-1"},
                    created_at=t_base + timedelta(minutes=40),
                )
            )
            session.add(
                AuditLog(
                    id="aud-unk",
                    actor="agent:ag-1",
                    entity_type="controller_settings",
                    entity_id="default",
                    event_type="future_custom_event",
                    detail_json={},
                    created_at=t_base + timedelta(minutes=5),
                )
            )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://test"
        ) as client:
            by_inst = (await client.get("/api/audit-logs?instance_id=inst-1")).json()["items"]
            assert {r["id"] for r in by_inst} == {"aud-ov", "aud-ari"}

            exp_inst = (await client.get("/api/audit-logs/export?instance_id=inst-1")).json()
            assert {r["id"] for r in exp_inst} == {"aud-ov", "aud-ari"}

            by_domain = (await client.get("/api/audit-logs?q=api.example.com")).json()["items"]
            assert {r["id"] for r in by_domain} == {"aud-ov", "aud-ari"}

            detail_events = (await client.get("/api/certificates/inst-1")).json()["audit_events"]
            assert {r["id"] for r in detail_events} == {"aud-ov", "aud-ari"}

            # LIKE wildcards must be escaped.
            assert (await client.get("/api/audit-logs?q=%25")).json()["items"] == []
            assert (await client.get("/api/audit-logs?q=a__1")).json()["items"] == []

            # Naive since must normalize as UTC rather than host local TZ.
            naive = (await client.get("/api/audit-logs?since=2026-12-25T10:30:00")).json()["items"]
            utc = (await client.get("/api/audit-logs?since=2026-12-25T10:30:00Z")).json()["items"]
            assert [r["id"] for r in naive] == [r["id"] for r in utc] == ["aud-ari"]

            # counts.config must equal rows returned by category=config (including unknown events).
            cfg_page = (await client.get("/api/audit-logs?category=config")).json()
            assert cfg_page["counts"]["config"] == len(cfg_page["items"])
            assert "aud-unk" in {r["id"] for r in cfg_page["items"]}
    finally:
        await store.dispose()


async def test_retry_deploy_resets_lifecycle_steps_to_awaiting_report(tmp_path: Path) -> None:
    from certguard.controller.db.models import CertificatePolicy

    app, store, _hub = await _build_app_and_store(tmp_path)
    now = datetime.now(UTC).replace(microsecond=0)
    try:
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
                    identifiers=["retry.example.com"],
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
                    sni_hostname="retry.example.com",
                    adapter="nginx",
                    desired_generation=1,
                    deployment_epoch=1,
                    last_attempted_epoch=1,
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
            await session.flush()
            session.add(
                Order(
                    id="ord-1",
                    request_id="req-1",
                    order_url="https://acme.test/order/1",
                    status="valid",
                    created_at=now,
                )
            )
            await session.flush()
            session.add(
                IssuedCert(
                    id="cert-1",
                    instance_id="inst-1",
                    order_id="ord-1",
                    cert_id="ari-cert-1",
                    leaf_fingerprint_sha256="c" * 64,
                    not_after=now + timedelta(days=90),
                    fullchain_pem="PEM",
                    ca_environment="production",
                    created_at=now,
                )
            )
            session.add(
                AuditLog(
                    id="aud-rb",
                    actor="agent:ag-1",
                    entity_type="server_certificate_instance",
                    entity_id="inst-1",
                    event_type="deployment_rolled_back",
                    detail_json={"generation": 1, "deployment_epoch": 1, "logs": "tls timeout"},
                    created_at=now + timedelta(seconds=10),
                )
            )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://test"
        ) as client:
            retried = await client.post("/api/certificates/inst-1/retry-deploy")
            assert retried.status_code == 200
            detail = (await client.get("/api/certificates/inst-1")).json()
            assert detail["deployment_outcome"] == "rolled_back"
            assert [s["state"] for s in detail["lifecycle"][3:]] == [
                "active",
                "pending",
                "pending",
            ]
    finally:
        await store.dispose()
