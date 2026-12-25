from __future__ import annotations

import asyncio
import hashlib
import os
import socket
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certguard.agent.client import (
    AgentIdentity,
    CaCertFilePin,
    JoinTokenError,
    SpkiSha256Pin,
    TlsPinMismatchError,
    cert_spki_sha256,
    enroll_agent_client,
    read_join_token,
    reenroll_agent_client,
    should_reenroll,
)
from certguard.controller.agents.hub import create_join_token
from certguard.controller.app import build_uvicorn_server, create_app
from certguard.controller.config import ControllerConfig, load_or_create_agent_ca
from certguard.controller.crypto import SecretBox
from certguard.controller.db.models import Base
from certguard.controller.db.store import Store


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _gen_tls_pair(dns_names: tuple[str, ...]) -> tuple[bytes, bytes, bytes, str]:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Client Test CA")])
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
    spki_pin = cert_spki_sha256(srv_cert.public_bytes(serialization.Encoding.DER))
    return (
        ca_cert.public_bytes(serialization.Encoding.PEM),
        srv_cert.public_bytes(serialization.Encoding.PEM),
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        spki_pin,
    )


def test_read_join_token_rejects_world_readable_file(tmp_path: Path) -> None:
    bad = tmp_path / "tok-bad"
    bad.write_text("secret-token\n", encoding="utf-8")
    os.chmod(bad, 0o644)
    with pytest.raises(JoinTokenError, match="0600"):
        read_join_token(token_stdin=False, token_file=bad)

    good = tmp_path / "tok-good"
    good.write_text("secret-token\n", encoding="utf-8")
    os.chmod(good, 0o600)
    assert read_join_token(token_stdin=False, token_file=good) == "secret-token"

    with pytest.raises(JoinTokenError):
        read_join_token(token_stdin=True, token_file=good)


def test_should_reenroll_uses_one_third_remaining_threshold(tmp_path: Path) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    ident = AgentIdentity(
        agent_id="ag",
        hostname="h",
        client_cert_path=tmp_path / "a.crt",
        client_key_path=tmp_path / "a.key",
        agent_ca_cert_path=tmp_path / "ca.crt",
        cert_not_before=now,
        cert_not_after=now + timedelta(days=30),
    )
    assert should_reenroll(ident, now=now + timedelta(days=19)) is False
    assert should_reenroll(ident, now=now + timedelta(days=20)) is True


async def test_spki_mismatch_aborts_before_sending_http_bytes(tmp_path: Path) -> None:
    _, srv_cert, srv_key, _ = _gen_tls_pair(("localhost", "127.0.0.1"))
    cert_path = tmp_path / "s.pem"
    key_path = tmp_path / "s.key"
    cert_path.write_bytes(srv_cert)
    key_path.write_bytes(srv_key)
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(str(cert_path), str(key_path))

    received_bytes: list[bytes] = []

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(4096), timeout=0.5)
            if data:
                received_bytes.append(data)
        except TimeoutError:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(_handle, host="127.0.0.1", port=0, ssl=ssl_ctx)
    port = int(server.sockets[0].getsockname()[1])
    try:
        wrong_pin = hashlib.sha256(b"wrong").hexdigest()
        with pytest.raises(TlsPinMismatchError):
            await enroll_agent_client(
                f"https://127.0.0.1:{port}",
                pin=SpkiSha256Pin(wrong_pin),
                join_token="must-never-leave-host",
                state_dir=tmp_path / "state",
                hostname="edge-1",
            )
        await asyncio.sleep(0.1)
        assert received_bytes == []
    finally:
        server.close()
        await server.wait_closed()


async def test_enroll_with_ca_and_spki_pin_and_reenroll_live(tmp_path: Path) -> None:
    db_path = tmp_path / "client.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    ca_pem, srv_cert, srv_key, spki_pin = _gen_tls_pair(("localhost", "127.0.0.1"))
    ca_path = tmp_path / "ctrl-ca.pem"
    sp = tmp_path / "srv.pem"
    kp = tmp_path / "srv.key"
    ca_path.write_bytes(ca_pem)
    sp.write_bytes(srv_cert)
    kp.write_bytes(srv_key)

    box = SecretBox({"k1": os.urandom(32)}, "k1")
    cfg = ControllerConfig(
        database_url=f"sqlite+aiosqlite:///{db_path}",
        data_dir=tmp_path / "ctrl",
        host="127.0.0.1",
        port=_free_port(),
        tls_cert_path=sp,
        tls_key_path=kp,
    )
    agent_ca = load_or_create_agent_ca(cfg, box)
    app = create_app(cfg, store=store, agent_ca=agent_ca)
    server = build_uvicorn_server(app, cfg)
    server_task = asyncio.create_task(server.serve())
    try:
        while not server.started:
            await asyncio.sleep(0.02)

        url = f"https://localhost:{cfg.port}"
        _, tok1 = await create_join_token(store, ttl_seconds=60)
        ident1 = await enroll_agent_client(
            url,
            pin=CaCertFilePin(ca_path),
            join_token=tok1,
            state_dir=tmp_path / "ag1",
            hostname="edge-1",
        )
        assert ident1.client_key_path.stat().st_mode & 0o777 == 0o600

        _, tok2 = await create_join_token(store, ttl_seconds=60)
        ident2 = await enroll_agent_client(
            url,
            pin=SpkiSha256Pin(f"sha256:{spki_pin}"),
            join_token=tok2,
            state_dir=tmp_path / "ag2",
            hostname="edge-2",
        )
        old_cert = ident2.client_cert_path.read_bytes()
        rotated = await reenroll_agent_client(
            url,
            pin=SpkiSha256Pin(spki_pin),
            state_dir=tmp_path / "ag2",
            identity=ident2,
        )
        assert rotated.agent_id == ident2.agent_id
        assert rotated.client_cert_path.read_bytes() != old_cert
    finally:
        server.should_exit = True
        await server_task
        await store.dispose()


async def test_ws_spki_mismatch_sends_zero_bytes_and_refuses_redirect(tmp_path: Path) -> None:
    from certguard.agent.client import AgentRunner
    from certguard.agent.state import InstanceStore

    _, srv_cert, srv_key, _ = _gen_tls_pair(("localhost", "127.0.0.1"))
    cert_path = tmp_path / "ws.pem"
    key_path = tmp_path / "ws.key"
    cert_path.write_bytes(srv_cert)
    key_path.write_bytes(srv_key)
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(str(cert_path), str(key_path))

    # Build a valid client cert so the agent has an identity to open WS with.
    client_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC).replace(microsecond=0)
    client_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge-1")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge-1")]))
        .public_key(client_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .sign(client_key, hashes.SHA256())
    )
    state_dir = tmp_path / "ag-state"
    state_dir.mkdir()
    c_path = state_dir / "agent.crt"
    k_path = state_dir / "agent.key"
    ca_path = state_dir / "agent-ca.crt"
    c_path.write_bytes(client_cert.public_bytes(serialization.Encoding.PEM))
    k_path.write_bytes(
        client_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ca_path.write_bytes(srv_cert)
    ident = AgentIdentity(
        agent_id="ag-1",
        hostname="edge-1",
        client_cert_path=c_path,
        client_key_path=k_path,
        agent_ca_cert_path=ca_path,
        cert_not_before=now - timedelta(minutes=5),
        cert_not_after=now + timedelta(days=30),
    )

    received: list[bytes] = []

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(4096), timeout=0.4)
            if data:
                received.append(data)
        except TimeoutError:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(_handle, host="127.0.0.1", port=0, ssl=ssl_ctx)
    port = int(server.sockets[0].getsockname()[1])
    try:
        runner = AgentRunner(
            f"https://127.0.0.1:{port}",
            pin=SpkiSha256Pin(hashlib.sha256(b"wrong-pin").hexdigest()),
            state_dir=state_dir,
            instance_store=InstanceStore(tmp_path / "certs"),
            adapters={},
        )
        with pytest.raises(TlsPinMismatchError):
            await runner._open_websocket(ident)
        await asyncio.sleep(0.1)
        assert received == []
    finally:
        server.close()
        await server.wait_closed()


def test_persist_identity_rejects_mismatch_and_rolls_back_on_write_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from certguard.agent.client import AgentClientError, _persist_identity

    def _make_pair() -> tuple[bytes, bytes]:
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(UTC).replace(microsecond=0)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge")]))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=30))
            .sign(key, hashes.SHA256())
        )
        return (
            cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )

    c1, k1 = _make_pair()
    c2, k2 = _make_pair()
    state_dir = tmp_path / "id"
    _persist_identity(
        state_dir,
        agent_id="ag-1",
        hostname="edge-1",
        client_cert_pem=c1,
        client_key_pem=k1,
        agent_ca_cert_pem=c1,
    )

    with pytest.raises(AgentClientError, match="match"):
        _persist_identity(
            state_dir,
            agent_id="ag-1",
            hostname="edge-1",
            client_cert_pem=c2,
            client_key_pem=k1,
            agent_ca_cert_pem=c1,
        )

    real_replace = os.replace

    def _fail_on_cert(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        if Path(dst).name == "agent.crt":
            raise OSError("ENOSPC: simulated disk full writing agent.crt")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _fail_on_cert)
    with pytest.raises(OSError, match="ENOSPC"):
        _persist_identity(
            state_dir,
            agent_id="ag-1",
            hostname="edge-1",
            client_cert_pem=c2,
            client_key_pem=k2,
            agent_ca_cert_pem=c1,
        )
    monkeypatch.setattr(os, "replace", real_replace)
    assert (state_dir / "agent.key").read_bytes() == k1
    assert (state_dir / "agent.crt").read_bytes() == c1


async def test_runner_buffers_lost_report_backs_off_and_isolates_instance_errors(
    tmp_path: Path,
) -> None:
    import json
    from unittest.mock import patch

    import websockets
    from websockets.frames import Close

    from certguard.agent.adapters.base import AdapterResult
    from certguard.agent.client import AgentRunner, _persist_identity
    from certguard.agent.state import InstanceStore
    from certguard.protocol.messages import (
        CsrDirective,
        DeployDirective,
        DesiredAgentState,
        InstanceDesiredState,
    )

    class _OkAdapter:
        name = "nginx"
        key_group = None

        async def validate(self) -> AdapterResult:
            return AdapterResult(ok=True, exit_code=0, stdout="", stderr="")

        async def reload(self) -> AdapterResult:
            return AdapterResult(ok=True, exit_code=0, stdout="", stderr="")

    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC).replace(microsecond=0)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge-1")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge-1")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    state_dir = tmp_path / "ag"
    _persist_identity(
        state_dir,
        agent_id="ag-1",
        hostname="edge-1",
        client_cert_pem=cert.public_bytes(serialization.Encoding.PEM),
        client_key_pem=key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        agent_ca_cert_pem=cert.public_bytes(serialization.Encoding.PEM),
    )

    # Finding #14: lost send after apply_deploy keeps report in _pending_reports.
    store = InstanceStore(tmp_path / "certs")
    runner = AgentRunner(
        "https://controller.invalid:8443",
        pin=SpkiSha256Pin(hashlib.sha256(b"x").hexdigest()),
        state_dir=state_dir,
        instance_store=store,
        adapters={"nginx": _OkAdapter()},
        initial_backoff_seconds=0.05,
        max_backoff_seconds=0.2,
        clock=lambda: now,
    )

    class _DroppingWs:
        async def send(self, _data: str) -> None:
            raise websockets.ConnectionClosedError(None, Close(1011, "drop"))

    inst_deploy = InstanceDesiredState(
        instance_id="inst-1",
        deploy=DeployDirective(
            generation=1,
            deployment_epoch=1,
            revision="gen-1-abc",
            fullchain_pem="-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----\n",
            adapter="nginx",
            listen_address="127.0.0.1",
            listen_port=443,
            sni_hostname="example.com",
        ),
    )
    with pytest.raises(websockets.ConnectionClosed):
        await runner._handle_instance(_DroppingWs(), inst_deploy)
    assert len(runner._pending_reports) == 1

    # Finding #15: rapid ConnectionClosed backs off instead of tight-looping.
    connect_calls = 0

    class _ClosingWs:
        async def send(self, _data: str) -> None:
            return None

        async def recv(self) -> str:
            raise websockets.ConnectionClosedError(None, Close(1011, "boom"))

        async def close(self) -> None:
            return None

    async def _fake_open(identity: AgentIdentity) -> _ClosingWs:
        nonlocal connect_calls
        connect_calls += 1
        return _ClosingWs()

    runner._pending_reports.clear()
    runner._open_websocket = _fake_open  # type: ignore[method-assign]
    stop = asyncio.Event()
    task = asyncio.create_task(runner.run(stop))
    await asyncio.sleep(0.18)
    stop.set()
    await asyncio.wait_for(task, timeout=1.0)
    assert connect_calls < 6

    # Finding #16: corrupt state.json on inst-bad does not crash runner or starve inst-good.
    bad_dir = tmp_path / "certs" / "inst-bad"
    bad_dir.mkdir(parents=True)
    (bad_dir / "state.json").write_text("{corrupt", encoding="utf-8")
    sent_good: list[str] = []
    snap = DesiredAgentState(
        instances=(
            InstanceDesiredState(
                instance_id="inst-bad",
                deploy=inst_deploy.deploy,
            ),
            InstanceDesiredState(
                instance_id="inst-good",
                csr=CsrDirective(
                    generation=1,
                    identifiers=("good.example.com",),
                    key_algorithm="ecdsa-p256",
                    rekey=True,
                ),
            ),
        )
    )
    delivered = False

    class _OneShotWs:
        async def send(self, data: str) -> None:
            sent_good.append(data)

        async def recv(self) -> str:
            nonlocal delivered
            if not delivered:
                delivered = True
                return snap.model_dump_json()
            await asyncio.sleep(5.0)
            return ""

        async def close(self) -> None:
            return None

    async def _fake_open2(identity: AgentIdentity) -> _OneShotWs:
        return _OneShotWs()

    runner2 = AgentRunner(
        "https://controller.invalid:8443",
        pin=SpkiSha256Pin(hashlib.sha256(b"x").hexdigest()),
        state_dir=state_dir,
        instance_store=store,
        adapters={"nginx": _OkAdapter()},
        clock=lambda: now,
    )
    runner2._open_websocket = _fake_open2  # type: ignore[method-assign]
    stop2 = asyncio.Event()
    with patch("certguard.agent.client.reenroll_agent_client"):
        task2 = asyncio.create_task(runner2.run(stop2))
        await asyncio.sleep(0.15)
        stop2.set()
        await asyncio.wait_for(task2, timeout=1.0)
    assert any(json.loads(item)["instance_id"] == "inst-good" for item in sent_good)


def test_wave4_client_symlink_ipv6_spki_expiry_and_adapters(tmp_path: Path) -> None:
    import asyncio
    from unittest.mock import MagicMock

    from certguard.agent.client import (
        AgentRunner,
        _verify_spki_if_pinned,
        _ws_url_from_https,
    )
    from certguard.agent.state import InstanceStore

    # #22: symlink token file rejected.
    target = tmp_path / "real.tok"
    target.write_text("secret-token\n", encoding="utf-8")
    os.chmod(target, 0o600)
    link = tmp_path / "link.tok"
    link.symlink_to(target)
    with pytest.raises(JoinTokenError, match="symlink"):
        read_join_token(token_stdin=False, token_file=link)

    # #20: IPv6 URL bracketing.
    assert _ws_url_from_https("https://[::1]:8443") == "wss://[::1]:8443/api/agents/ws"

    # #17: expired cert rejected under SPKI pin.
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC).replace(microsecond=0)
    expired = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ctrl")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ctrl")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=10))
        .not_valid_after(now - timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    der = expired.public_bytes(serialization.Encoding.DER)
    ssl_obj = MagicMock()
    ssl_obj.getpeercert.return_value = der
    with pytest.raises(TlsPinMismatchError, match="validity"):
        _verify_spki_if_pinned(ssl_obj, SpkiSha256Pin(cert_spki_sha256(der)))

    # #21: empty adapters does not crash run_startup_recovery when nothing is in progress.
    runner = AgentRunner(
        "https://controller.invalid:8443",
        pin=SpkiSha256Pin(hashlib.sha256(b"x").hexdigest()),
        state_dir=tmp_path / "s",
        instance_store=InstanceStore(tmp_path / "c"),
        adapters={},
    )
    assert asyncio.run(runner.run_startup_recovery()) == []


async def test_wave4_runner_multi_adapter_reenroll_truncated_http_and_cancel(
    tmp_path: Path,
) -> None:
    from unittest.mock import patch

    from certguard.agent.adapters.base import AdapterResult
    from certguard.agent.client import (
        AgentClientError,
        AgentRunner,
        _persist_identity,
        _pinned_https_post_json,
    )
    from certguard.agent.state import AgentInstanceState, InstanceStore
    from certguard.agent.tls_probe import TlsProbeError

    class _NamedAdapter:
        def __init__(self, name: str) -> None:
            self.name = name
            self.key_group = None
            self.reloads = 0

        async def validate(self) -> AdapterResult:
            return AdapterResult(ok=True, exit_code=0, stdout="", stderr="")

        async def reload(self) -> AdapterResult:
            self.reloads += 1
            return AdapterResult(ok=True, exit_code=0, stdout="", stderr="")

    # #21: multi-adapter startup recovery selects metadata adapter ('caddy', not 'nginx').
    store = InstanceStore(tmp_path / "certs")
    inst_dir = store.instance_dir("inst-caddy")
    rel_dir = inst_dir / "releases" / "gen-1-r1"
    rel_dir.mkdir(parents=True)
    now = datetime.now(UTC).replace(microsecond=0)
    (rel_dir / "metadata.json").write_text(
        (
            '{"adapter":"caddy","deployment_epoch":1,"generation":1,'
            '"instance_id":"inst-caddy","leaf_fingerprint_sha256":"'
            + "a" * 64
            + '","listen_address":"127.0.0.1","listen_port":443,'
            f'"not_after":"{(now + timedelta(days=30)).isoformat()}",'
            '"revision":"gen-1-r1","sni_hostname":"caddy.example.com"}'
        ),
        encoding="utf-8",
    )
    (inst_dir / "current").symlink_to("releases/gen-1-r1")
    store.save_state(
        AgentInstanceState(
            instance_id="inst-caddy",
            active_revision=None,
            previous_revision=None,
            last_attempted_epoch=0,
            in_progress_epoch=1,
        )
    )
    nginx_ad = _NamedAdapter("nginx")
    caddy_ad = _NamedAdapter("caddy")

    async def _fail_probe(*_args: object) -> None:
        raise TlsProbeError("boom", attempts=1, last_error="boom")

    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge-1")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge-1")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    state_dir = tmp_path / "ag"
    _persist_identity(
        state_dir,
        agent_id="ag-1",
        hostname="edge-1",
        client_cert_pem=cert.public_bytes(serialization.Encoding.PEM),
        client_key_pem=key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        agent_ca_cert_pem=cert.public_bytes(serialization.Encoding.PEM),
    )
    rec_runner = AgentRunner(
        "https://controller.invalid:8443",
        pin=SpkiSha256Pin(hashlib.sha256(b"x").hexdigest()),
        state_dir=state_dir,
        instance_store=store,
        adapters={"nginx": nginx_ad, "caddy": caddy_ad},
    )
    rec_runner._make_probe_fn = lambda: _fail_probe  # type: ignore[method-assign]
    await rec_runner.run_startup_recovery()
    assert nginx_ad.reloads == 0
    assert caddy_ad.reloads == 0  # active_revision is None -> no reload, only checks adapter
    # Verify with active_revision set so reload actually fires on caddy, not nginx.
    store.save_state(
        AgentInstanceState(
            instance_id="inst-caddy",
            active_revision="gen-1-r1",
            previous_revision=None,
            last_attempted_epoch=1,
            in_progress_epoch=2,
        )
    )
    await rec_runner.run_startup_recovery()
    assert nginx_ad.reloads == 0
    assert caddy_ad.reloads == 1

    # #19: truncated HTTP response wrapped as AgentClientError.
    class _FakeWriter:
        def get_extra_info(self, _key: str) -> None:
            return None

        def write(self, _data: bytes) -> None:
            return None

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            return None

        async def wait_closed(self) -> None:
            return None

    class _TruncatedReader:
        async def readuntil(self, _sep: bytes) -> bytes:
            return b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"

        async def readexactly(self, _n: int) -> bytes:
            raise asyncio.IncompleteReadError(partial=b"hi", expected=100)

    async def _fake_open_conn(*_args: object, **_kwargs: object) -> tuple[object, object]:
        return _TruncatedReader(), _FakeWriter()

    with (
        patch("certguard.agent.client.asyncio.open_connection", side_effect=_fake_open_conn),
        pytest.raises(AgentClientError, match="truncated"),
    ):
        await _pinned_https_post_json(
            "https://controller.invalid:8443",
            "/api/agents/reenroll",
            {"csr_pem": "x"},
            pin=CaCertFilePin(state_dir / "agent-ca.crt"),
        )

    # #18: long-lived healthy WS checks should_reenroll periodically while connected.
    clock_now = [now]
    reenroll_calls = 0

    class _IdleWs:
        async def send(self, _data: str) -> None:
            return None

        async def recv(self) -> str:
            await asyncio.sleep(5.0)
            return ""

        async def close(self) -> None:
            return None

    async def _open_idle(identity: AgentIdentity) -> _IdleWs:
        return _IdleWs()

    async def _fake_reenroll(*_args: object, **_kwargs: object) -> AgentIdentity:
        nonlocal reenroll_calls
        reenroll_calls += 1
        clock_now[0] = now
        return AgentIdentity.load(state_dir)

    runner = AgentRunner(
        "https://controller.invalid:8443",
        pin=SpkiSha256Pin(hashlib.sha256(b"x").hexdigest()),
        state_dir=state_dir,
        instance_store=InstanceStore(tmp_path / "empty-certs"),
        adapters={"nginx": nginx_ad},
        reenroll_check_interval_seconds=0.05,
        clock=lambda: clock_now[0],
    )
    runner._open_websocket = _open_idle  # type: ignore[method-assign]
    stop = asyncio.Event()
    with patch("certguard.agent.client.reenroll_agent_client", side_effect=_fake_reenroll):
        task = asyncio.create_task(runner.run(stop))
        await asyncio.sleep(0.06)
        clock_now[0] = now + timedelta(days=25)
        await asyncio.sleep(0.15)
        stop.set()
        await asyncio.wait_for(task, timeout=1.0)
    assert reenroll_calls >= 1

    # #23: cancelling runner.run() leaves no leaked Event.wait / recv tasks.
    runner3 = AgentRunner(
        "https://controller.invalid:8443",
        pin=SpkiSha256Pin(hashlib.sha256(b"x").hexdigest()),
        state_dir=state_dir,
        instance_store=InstanceStore(tmp_path / "empty-certs2"),
        adapters={"nginx": nginx_ad},
        reenroll_check_interval_seconds=5.0,
        clock=lambda: now,
    )
    runner3._open_websocket = _open_idle  # type: ignore[method-assign]
    before = {t for t in asyncio.all_tasks() if t is not asyncio.current_task()}
    stop3 = asyncio.Event()
    task3 = asyncio.create_task(runner3.run(stop3))
    await asyncio.sleep(0.05)
    task3.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task3
    await asyncio.sleep(0.02)
    after = {t for t in asyncio.all_tasks() if t is not asyncio.current_task()}
    assert after == before


async def test_ws_refuses_302_redirect_ipv6_host_header_and_live_lost_reenroll(
    tmp_path: Path,
) -> None:
    from unittest.mock import patch

    import websockets

    from certguard.agent.client import (
        AgentRunner,
        _pinned_https_post_json,
    )
    from certguard.agent.state import InstanceStore
    from certguard.controller.db.models import Agent

    # 1. Matching-pin WS server replying 302 Found must NOT redirect to target server.
    _, srv_cert, srv_key, spki_pin = _gen_tls_pair(("localhost", "127.0.0.1"))
    cert_path = tmp_path / "r.pem"
    key_path = tmp_path / "r.key"
    cert_path.write_bytes(srv_cert)
    key_path.write_bytes(srv_key)
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(str(cert_path), str(key_path))

    target_hits: list[bytes] = []

    async def _target(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(4096), timeout=0.3)
            if data:
                target_hits.append(data)
        except TimeoutError:
            pass
        finally:
            writer.close()

    target_srv = await asyncio.start_server(_target, host="127.0.0.1", port=0, ssl=srv_ctx)
    target_port = int(target_srv.sockets[0].getsockname()[1])

    async def _redirect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=1.0)
            resp = (
                "HTTP/1.1 302 Found\r\n"
                f"Location: wss://127.0.0.1:{target_port}/api/agents/ws\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(resp)
            await writer.drain()
        finally:
            writer.close()

    redirect_srv = await asyncio.start_server(_redirect, host="127.0.0.1", port=0, ssl=srv_ctx)
    redirect_port = int(redirect_srv.sockets[0].getsockname()[1])

    state_dir = tmp_path / "ag-redir"
    state_dir.mkdir()
    now = datetime.now(UTC).replace(microsecond=0)
    ck = ec.generate_private_key(ec.SECP256R1())
    cc = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge")]))
        .public_key(ck.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .sign(ck, hashes.SHA256())
    )
    cp = state_dir / "agent.crt"
    kp = state_dir / "agent.key"
    cap = state_dir / "agent-ca.crt"
    cp.write_bytes(cc.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(
        ck.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cap.write_bytes(srv_cert)
    ident = AgentIdentity(
        agent_id="ag-r",
        hostname="edge",
        client_cert_path=cp,
        client_key_path=kp,
        agent_ca_cert_path=cap,
        cert_not_before=now - timedelta(minutes=5),
        cert_not_after=now + timedelta(days=30),
    )
    try:
        runner = AgentRunner(
            f"https://127.0.0.1:{redirect_port}",
            pin=SpkiSha256Pin(spki_pin),
            state_dir=state_dir,
            instance_store=InstanceStore(tmp_path / "certs"),
            adapters={},
        )
        with pytest.raises(websockets.InvalidStatus) as exc_info:
            await runner._open_websocket(ident)
        assert exc_info.value.response.status_code == 302
        await asyncio.sleep(0.1)
        assert target_hits == []
    finally:
        redirect_srv.close()
        target_srv.close()
        await redirect_srv.wait_closed()
        await target_srv.wait_closed()

    # 2. IPv6 HTTP Host header bracketing.
    captured_bytes: list[bytes] = []

    class _CapWriter:
        def get_extra_info(self, _key: str) -> None:
            return None

        def write(self, data: bytes) -> None:
            captured_bytes.append(data)

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            return None

        async def wait_closed(self) -> None:
            return None

    class _OkReader:
        async def readuntil(self, _sep: bytes) -> bytes:
            return b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"

        async def readexactly(self, _n: int) -> bytes:
            return b"{}"

    async def _cap_conn(*_args: object, **_kwargs: object) -> tuple[object, object]:
        return _OkReader(), _CapWriter()

    with patch("certguard.agent.client.asyncio.open_connection", side_effect=_cap_conn):
        await _pinned_https_post_json(
            "https://[::1]:8443",
            "/api/agents/enroll",
            {},
            pin=CaCertFilePin(cap),
        )
    assert b"Host: [::1]:8443\r\n" in b"".join(captured_bytes)

    # 3. End-to-end AgentRunner recovery after lost HTTP 200 on /api/agents/reenroll.
    db_path = tmp_path / "lost-reenroll.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    box = SecretBox({"k1": os.urandom(32)}, "k1")
    cfg = ControllerConfig(
        database_url=f"sqlite+aiosqlite:///{db_path}",
        data_dir=tmp_path / "ctrl-lost",
        host="127.0.0.1",
        port=_free_port(),
        tls_cert_path=cert_path,
        tls_key_path=key_path,
        revocation_sweep_seconds=0.1,
    )
    agent_ca = load_or_create_agent_ca(cfg, box)
    app = create_app(cfg, store=store, agent_ca=agent_ca)
    server = build_uvicorn_server(app, cfg)
    server_task = asyncio.create_task(server.serve())
    try:
        while not server.started:
            await asyncio.sleep(0.02)
        url = f"https://localhost:{cfg.port}"
        _, tok = await create_join_token(store, ttl_seconds=60)
        ag_dir = tmp_path / "ag-live"
        enrolled = await enroll_agent_client(
            url,
            pin=SpkiSha256Pin(spki_pin),
            join_token=tok,
            state_dir=ag_dir,
            hostname="edge-lost",
        )
        old_cert = enrolled.client_cert_path.read_bytes()
        # Trigger server-side rotation while simulating lost response (agent keeps old cert/key).
        old_key = enrolled.client_key_path.read_bytes()
        old_ca = enrolled.agent_ca_cert_path.read_bytes()
        old_id_json = (ag_dir / "identity.json").read_bytes()
        await reenroll_agent_client(
            url,
            pin=SpkiSha256Pin(spki_pin),
            state_dir=ag_dir,
            identity=enrolled,
        )
        enrolled.client_cert_path.write_bytes(old_cert)
        enrolled.client_key_path.write_bytes(old_key)
        enrolled.agent_ca_cert_path.write_bytes(old_ca)
        (ag_dir / "identity.json").write_bytes(old_id_json)

        # AgentRunner hits superseded WS (1008) -> retries reenroll -> persists new cert -> clears DB grace.
        live_runner = AgentRunner(
            url,
            pin=SpkiSha256Pin(spki_pin),
            state_dir=ag_dir,
            instance_store=InstanceStore(tmp_path / "certs-live"),
            adapters={},
            initial_backoff_seconds=0.05,
            max_backoff_seconds=0.2,
        )
        stop = asyncio.Event()
        task = asyncio.create_task(live_runner.run(stop))
        for _ in range(80):
            async with store.read() as s:
                ag = await s.get(Agent, enrolled.agent_id)
                if ag is not None and ag.previous_mtls_fingerprint is None:
                    break
            await asyncio.sleep(0.05)
        stop.set()
        await asyncio.wait_for(task, timeout=2.0)

        assert enrolled.client_cert_path.read_bytes() != old_cert
        async with store.read() as s:
            ag = await s.get(Agent, enrolled.agent_id)
            assert ag is not None
            assert ag.previous_mtls_fingerprint is None
            assert ag.previous_mtls_expires_at is None
    finally:
        server.should_exit = True
        await server_task
        await store.dispose()
