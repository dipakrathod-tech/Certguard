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
