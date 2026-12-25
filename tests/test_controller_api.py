from __future__ import annotations

import asyncio
import base64
import os
import socket
import ssl
from pathlib import Path

import httpx
import pytest
import websockets
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certguard.controller.agents.hub import create_join_token, revoke_agent
from certguard.controller.app import build_uvicorn_server, create_app
from certguard.controller.config import ControllerConfig, load_or_create_agent_ca
from certguard.controller.crypto import SecretBox
from certguard.controller.db.models import Base
from certguard.controller.db.store import Store
from certguard.protocol.messages import parse_controller_message


def _generate_server_cert(dns_names: tuple[str, ...]) -> tuple[bytes, bytes, bytes]:
    from datetime import UTC, datetime, timedelta

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test TLS CA")])
    now = datetime.now(UTC).replace(microsecond=0)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0])]))
        .issuer_name(ca_cert.subject)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in dns_names]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return (
        ca_cert.public_bytes(serialization.Encoding.PEM),
        srv_cert.public_bytes(serialization.Encoding.PEM),
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_agent_csr(cn: str = "agent") -> tuple[str, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .sign(key, hashes.SHA256())
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return csr_pem, key_pem


async def test_controller_enroll_reenroll_mtls_ws_and_revocation_live(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "ctrl.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    ca_pem, srv_cert, srv_key = _generate_server_cert(("localhost", "127.0.0.1"))
    srv_cert_path = tmp_path / "server.pem"
    srv_key_path = tmp_path / "server.key"
    srv_cert_path.write_bytes(srv_cert)
    srv_key_path.write_bytes(srv_key)

    secret_box = SecretBox({"k1": base64.urlsafe_b64decode(base64.urlsafe_b64encode(os.urandom(32)))}, "k1")
    config = ControllerConfig(
        database_url=f"sqlite+aiosqlite:///{db_path}",
        data_dir=tmp_path,
        host="127.0.0.1",
        port=_free_port(),
        tls_cert_path=srv_cert_path,
        tls_key_path=srv_key_path,
        revocation_sweep_seconds=0.1,
    )
    agent_ca = load_or_create_agent_ca(config, secret_box)
    # Reloading from disk decrypts the exact same AgentCA.
    reloaded_ca = load_or_create_agent_ca(config, secret_box)
    assert reloaded_ca.export_ca_cert_pem() == agent_ca.export_ca_cert_pem()

    app = create_app(config, store=store, agent_ca=agent_ca)
    server = build_uvicorn_server(app, config)
    server_task = asyncio.create_task(server.serve())
    base_url = f"https://localhost:{config.port}"
    ws_url = f"wss://localhost:{config.port}/api/agents/ws"
    trust_no_client = ssl.create_default_context(cadata=ca_pem.decode("ascii"))

    try:
        for _ in range(50):
            if server.started:
                break
            await asyncio.sleep(0.05)
        assert server.started

        _, raw_token = await create_join_token(store, ttl_seconds=60)
        csr1_pem, key1_pem = _make_agent_csr("edge-1")

        async with httpx.AsyncClient(verify=trust_no_client) as client:
            # Malformed CSR must not consume the join token.
            bad_csr = await client.post(
                f"{base_url}/api/agents/enroll",
                json={
                    "join_token": raw_token,
                    "hostname": "edge-1",
                    "csr_pem": "not a csr",
                },
            )
            assert bad_csr.status_code == 400

            # Concurrent double-enroll with same token: exactly one succeeds.
            r_a, r_b = await asyncio.gather(
                client.post(
                    f"{base_url}/api/agents/enroll",
                    json={
                        "join_token": raw_token,
                        "hostname": "edge-1",
                        "csr_pem": csr1_pem,
                    },
                ),
                client.post(
                    f"{base_url}/api/agents/enroll",
                    json={
                        "join_token": raw_token,
                        "hostname": "edge-1",
                        "csr_pem": csr1_pem,
                    },
                ),
            )
            statuses = sorted([r_a.status_code, r_b.status_code])
            assert statuses == [200, 401]
            winner = r_a if r_a.status_code == 200 else r_b
            enrolled = winner.json()
            agent_id = enrolled["agent_id"]

            # Replay fails.
            replay = await client.post(
                f"{base_url}/api/agents/enroll",
                json={
                    "join_token": raw_token,
                    "hostname": "edge-1",
                    "csr_pem": csr1_pem,
                },
            )
            assert replay.status_code == 401

        # WS without client cert is rejected.
        with pytest.raises((websockets.InvalidStatus, websockets.ConnectionClosed, OSError)):
            async with websockets.connect(ws_url, ssl=trust_no_client) as ws:
                await ws.recv()

        cert1_path = tmp_path / "agent1.pem"
        key1_path = tmp_path / "agent1.key"
        cert1_path.write_text(enrolled["client_cert_pem"], encoding="ascii")
        key1_path.write_bytes(key1_pem)
        ctx1 = ssl.create_default_context(cadata=ca_pem.decode("ascii"))
        ctx1.load_cert_chain(str(cert1_path), str(key1_path))

        # WS with enrolled cert receives DesiredAgentState.
        async with websockets.connect(ws_url, ssl=ctx1) as ws:
            initial = parse_controller_message(await ws.recv())
            assert initial.instances == ()

        # Re-enroll rotates cert keeping agent_id, immediately closes active WS with ctx1,
        # rejects ctx1 on WS, yet allows ctx1 to retry reenroll until the renewed cert connects.
        csr2_pem, _ = _make_agent_csr("edge-1")
        async with websockets.connect(ws_url, ssl=ctx1) as old_ws:
            _ = await old_ws.recv()
            async with httpx.AsyncClient(verify=ctx1) as mtls_client:
                reenroll = await mtls_client.post(
                    f"{base_url}/api/agents/reenroll",
                    json={"csr_pem": csr2_pem},
                )
                assert reenroll.status_code == 200
                rotated = reenroll.json()
                assert rotated["agent_id"] == agent_id
            with pytest.raises(websockets.ConnectionClosed):
                await asyncio.wait_for(old_ws.recv(), timeout=2.0)

        with pytest.raises((websockets.InvalidStatus, websockets.ConnectionClosed, OSError)):
            async with websockets.connect(ws_url, ssl=ctx1) as ws:
                await ws.recv()

        # Simulate lost HTTP 200 response: agent still holding ctx1 can retry reenroll,
        # and retrying must not extend previous_mtls_expires_at.
        from certguard.controller.db.models import Agent

        async with store.read() as session:
            ag_before = await session.get(Agent, agent_id)
            assert ag_before is not None
            assert ag_before.previous_mtls_expires_at is not None
            orig_grace_expiry = ag_before.previous_mtls_expires_at

        csr3_pem, key3_pem = _make_agent_csr("edge-1")
        async with httpx.AsyncClient(verify=ctx1) as mtls_client:
            retry_reenroll = await mtls_client.post(
                f"{base_url}/api/agents/reenroll",
                json={"csr_pem": csr3_pem},
            )
            assert retry_reenroll.status_code == 200
            rotated = retry_reenroll.json()
            assert rotated["agent_id"] == agent_id

        async with store.read() as session:
            ag_after_retry = await session.get(Agent, agent_id)
            assert ag_after_retry is not None
            assert ag_after_retry.previous_mtls_expires_at == orig_grace_expiry

        # Expired previous_mtls_expires_at rejects ctx1 with 401.
        from datetime import UTC, datetime, timedelta

        async with store.write() as session:
            ag_exp = await session.get(Agent, agent_id)
            assert ag_exp is not None
            ag_exp.previous_mtls_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        async with httpx.AsyncClient(verify=ctx1) as mtls_client:
            expired_retry = await mtls_client.post(
                f"{base_url}/api/agents/reenroll",
                json={"csr_pem": csr3_pem},
            )
            assert expired_retry.status_code == 401

        # Restore active grace window so WS connect below proves it clears both columns.
        async with store.write() as session:
            ag_restore = await session.get(Agent, agent_id)
            assert ag_restore is not None
            ag_restore.previous_mtls_expires_at = orig_grace_expiry

        cert2_path = tmp_path / "agent2.pem"
        key2_path = tmp_path / "agent2.key"
        cert2_path.write_text(rotated["client_cert_pem"], encoding="ascii")
        key2_path.write_bytes(key3_pem)
        ctx2 = ssl.create_default_context(cadata=ca_pem.decode("ascii"))
        ctx2.load_cert_chain(str(cert2_path), str(key2_path))

        # Live WS connect with renewed cert clears both previous_mtls_* columns, and
        # revocation immediately closes active WS.
        async with websockets.connect(ws_url, ssl=ctx2) as ws:
            _ = await ws.recv()
            async with store.read() as session:
                ag_cleared = await session.get(Agent, agent_id)
                assert ag_cleared is not None
                assert ag_cleared.previous_mtls_fingerprint is None
                assert ag_cleared.previous_mtls_expires_at is None
            async with httpx.AsyncClient(verify=ctx1) as mtls_client:
                stale_reenroll = await mtls_client.post(
                    f"{base_url}/api/agents/reenroll",
                    json={"csr_pem": csr2_pem},
                )
                assert stale_reenroll.status_code == 401
            assert await revoke_agent(store, app.state.hub, agent_id) is True
            closed_exc = False
            try:
                await asyncio.wait_for(ws.recv(), timeout=2.0)
            except websockets.ConnectionClosed:
                closed_exc = True
            assert closed_exc

        # Reconnect after revocation fails.
        with pytest.raises((websockets.InvalidStatus, websockets.ConnectionClosed, OSError)):
            async with websockets.connect(ws_url, ssl=ctx2) as ws:
                await ws.recv()
    finally:
        server.should_exit = True
        await server_task
        await store.dispose()


def test_load_or_create_agent_ca_concurrent_threads_no_corruption(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    box = SecretBox({"k1": os.urandom(32)}, "k1")
    for idx in range(20):
        cfg = ControllerConfig(
            database_url=f"sqlite+aiosqlite:///{tmp_path / f'c{idx}.db'}",
            data_dir=tmp_path / f"ca-{idx}",
        )
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(
                pool.map(lambda _, c=cfg: load_or_create_agent_ca(c, box), range(4))
            )
        pems = {ca.export_ca_cert_pem() for ca in results}
        assert len(pems) == 1
        reloaded = load_or_create_agent_ca(cfg, box)
        assert reloaded.export_ca_cert_pem() in pems


async def test_lifespan_disposes_store_when_sweep_task_failed(tmp_path: Path) -> None:
    from unittest.mock import AsyncMock

    from certguard.controller.agents.hub import AgentHub

    db_path = tmp_path / "life.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    cfg = ControllerConfig(
        database_url=f"sqlite+aiosqlite:///{db_path}",
        data_dir=tmp_path / "ctrl",
        revocation_sweep_seconds=0.05,
    )
    box = SecretBox({"k1": os.urandom(32)}, "k1")
    agent_ca = load_or_create_agent_ca(cfg, box)
    hub = AgentHub(store, revocation_sweep_seconds=0.05)

    async def _boom(stop_event: asyncio.Event) -> None:
        raise RuntimeError("sweep boom")

    hub.run_revocation_sweep = _boom  # type: ignore[method-assign]
    owned_store = Store(f"sqlite+aiosqlite:///{db_path}")
    dispose_mock = AsyncMock(wraps=owned_store.dispose)
    owned_store.dispose = dispose_mock  # type: ignore[method-assign]

    from unittest.mock import patch

    try:
        with patch("certguard.controller.app.Store", return_value=owned_store):
            app = create_app(cfg, agent_ca=agent_ca, hub=hub)
            async with app.router.lifespan_context(app):
                await asyncio.sleep(0.02)
        assert dispose_mock.await_count == 1
    finally:
        await Store.dispose(owned_store)
        await store.dispose()


def test_controller_config_rejects_invalid_numeric_env_and_cli_help() -> None:
    import certguard

    for bad_env in (
        {"CERTGUARD_PORT": "99999"},
        {"CERTGUARD_JOIN_TOKEN_TTL_SECONDS": "0"},
        {"CERTGUARD_AGENT_CERT_VALIDITY_DAYS": "0"},
        {"CERTGUARD_REVOCATION_SWEEP_SECONDS": "-1"},
        {"CERTGUARD_REVOCATION_SWEEP_SECONDS": "nan"},
        {"CERTGUARD_HEARTBEAT_PERSIST_SECONDS": "0"},
        {"CERTGUARD_MAX_WS_MESSAGE_BYTES": "0"},
    ):
        with pytest.raises(ValueError):
            ControllerConfig.from_env(bad_env)

    with pytest.raises(SystemExit) as exc_info:
        certguard.main(["controller", "--help"])
    assert exc_info.value.code == 0


async def test_enroll_rejects_whitespace_hostname_and_stale_expiry(tmp_path: Path) -> None:
    from datetime import UTC, datetime, timedelta
    from unittest.mock import patch

    from certguard.controller.api.agents import EnrollRequest, enroll_agent
    from certguard.controller.db.models import AgentJoinToken

    with pytest.raises(ValueError):
        EnrollRequest(join_token="tok", hostname="   ", csr_pem="csr")

    db_path = tmp_path / "exp.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    cfg = ControllerConfig(
        database_url=f"sqlite+aiosqlite:///{db_path}",
        data_dir=tmp_path / "ca",
    )
    box = SecretBox({"k1": os.urandom(32)}, "k1")
    agent_ca = load_or_create_agent_ca(cfg, box)
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    _, raw_token = await create_join_token(store, ttl_seconds=10, now=t0)
    csr_pem, _ = _make_agent_csr("edge-exp")
    calls = 0

    def _advancing_now() -> datetime:
        nonlocal calls
        calls += 1
        return t0 + (timedelta(seconds=5) if calls == 1 else timedelta(seconds=60))

    class _FakeState:
        pass

    st = _FakeState()
    st.store = store  # type: ignore[attr-defined]
    st.agent_ca = agent_ca  # type: ignore[attr-defined]
    st.config = cfg  # type: ignore[attr-defined]

    class _FakeApp:
        state = st

    class _FakeReq:
        app = _FakeApp()

    from fastapi import HTTPException
    from sqlalchemy import select

    try:
        with (
            patch("certguard.controller.api.agents.utc_now", side_effect=_advancing_now),
            pytest.raises(HTTPException) as exc_info,
        ):
            await enroll_agent(
                EnrollRequest(join_token=raw_token, hostname="edge-exp", csr_pem=csr_pem),
                _FakeReq(),  # type: ignore[arg-type]
            )
        assert exc_info.value.status_code == 401
        async with store.read() as session:
            tok = (await session.execute(select(AgentJoinToken))).scalar_one()
            assert tok.consumed_at is None
    finally:
        await store.dispose()


async def test_notify_and_ignore_logs_and_does_not_raise() -> None:
    from unittest.mock import AsyncMock

    from certguard.controller.app import _notify_and_ignore

    fake_hub = AsyncMock()
    fake_hub.notify_agent.side_effect = RuntimeError("db offline")
    await _notify_and_ignore(fake_hub, "ag-1")
    fake_hub.notify_agent.assert_awaited_once_with("ag-1")
