from __future__ import annotations

import asyncio
import hashlib
import ssl
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Self

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certguard.agent.tls_probe import (
    TlsProbeError,
    cert_matches_hostname,
    map_probe_connect_host,
    probe_tls,
)


def _generate_ca() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Probe CA")])
    now = datetime.now(UTC).replace(microsecond=0)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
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
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert, cert.public_bytes(serialization.Encoding.PEM)


def _issue_leaf(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    dns_names: Sequence[str],
    *,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
) -> tuple[bytes, bytes, str, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC).replace(microsecond=0)
    start = not_before if not_before is not None else now - timedelta(minutes=5)
    end = not_after if not_after is not None else now + timedelta(days=7)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0])]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in dns_names]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return cert_pem, key_pem, fp, cert


def _build_server_ssl_context(cert_pem: bytes, key_pem: bytes) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.TemporaryDirectory() as tmpdir:
        cert_path = Path(tmpdir) / "fullchain.crt"
        key_path = Path(tmpdir) / "private.key"
        cert_path.write_bytes(cert_pem)
        key_path.write_bytes(key_pem)
        ctx.load_cert_chain(str(cert_path), str(key_path))
    return ctx


class _SwappableTlsServer:
    def __init__(self, initial_ctx: ssl.SSLContext) -> None:
        self._ctx = initial_ctx
        self._server: asyncio.base_events.Server | None = None
        self.port = 0

    def swap(self, new_ctx: ssl.SSLContext) -> None:
        self._ctx = new_ctx

    def _sni_callback(
        self,
        ssl_object: ssl.SSLObject,
        _server_name: str,
        _initial_ctx: ssl.SSLContext,
    ) -> None:
        ssl_object.context = self._ctx

    async def __aenter__(self) -> Self:
        boot_ctx = self._ctx
        boot_ctx.sni_callback = self._sni_callback
        self._server = await asyncio.start_server(
            self._handle,
            host="127.0.0.1",
            port=0,
            ssl=boot_ctx,
        )
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return self

    async def _handle(
        self,
        _reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        writer.close()
        with suppress(OSError, ssl.SSLError):
            await writer.wait_closed()

    async def __aexit__(self, *_: object) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


def test_map_probe_connect_host() -> None:
    assert map_probe_connect_host("0.0.0.0") == "127.0.0.1"
    assert map_probe_connect_host("::") == "::1"
    assert map_probe_connect_host("[::1]") == "::1"
    assert map_probe_connect_host("10.0.0.5") == "10.0.0.5"
    with pytest.raises(ValueError):
        map_probe_connect_host("   ")


def test_cert_matches_hostname_handles_exact_and_single_label_wildcard() -> None:
    ca_key, ca_cert, _ = _generate_ca()
    _, _, _, cert = _issue_leaf(ca_key, ca_cert, ("example.com", "*.example.com"))

    assert cert_matches_hostname(cert, "example.com")
    assert cert_matches_hostname(cert, "API.EXAMPLE.COM.")
    assert cert_matches_hostname(cert, "api.example.com")
    assert not cert_matches_hostname(cert, "a.b.example.com")
    assert not cert_matches_hostname(cert, "other.com")


async def test_probe_tls_retries_across_worker_drain_and_verifies_cert() -> None:
    ca_key, ca_cert, ca_pem = _generate_ca()
    cert_a, key_a, _, _ = _issue_leaf(ca_key, ca_cert, ("example.com", "*.example.com"))
    cert_b, key_b, fp_b, _ = _issue_leaf(ca_key, ca_cert, ("example.com", "*.example.com"))
    trust_ctx = ssl.create_default_context(cadata=ca_pem.decode("ascii"))

    async with _SwappableTlsServer(_build_server_ssl_context(cert_a, key_a)) as srv:
        async def _swap_later() -> None:
            await asyncio.sleep(0.15)
            srv.swap(_build_server_ssl_context(cert_b, key_b))

        swap_task = asyncio.create_task(_swap_later())
        result = await probe_tls(
            "0.0.0.0",
            srv.port,
            "api.example.com",
            fp_b,
            expected_identifiers=("example.com", "*.example.com"),
            trust_ssl_context=trust_ctx,
            timeout_seconds=2.0,
            initial_backoff_seconds=0.04,
            max_backoff_seconds=0.1,
        )
        await swap_task

    assert result.connected_host == "127.0.0.1"
    assert result.leaf_fingerprint_sha256 == fp_b
    assert result.attempts >= 2
    assert "example.com" in result.sans


async def test_probe_tls_fails_on_wrong_fingerprint_untrusted_ca_hostname_and_expiry() -> None:
    ca_key, ca_cert, ca_pem = _generate_ca()
    _, _, other_ca_pem = _generate_ca()
    cert_pem, key_pem, fp, _ = _issue_leaf(ca_key, ca_cert, ("example.com",))
    trust_ctx = ssl.create_default_context(cadata=ca_pem.decode("ascii"))
    wrong_trust_ctx = ssl.create_default_context(cadata=other_ca_pem.decode("ascii"))

    async with _SwappableTlsServer(_build_server_ssl_context(cert_pem, key_pem)) as srv:
        with pytest.raises(TlsProbeError) as fp_exc:
            await probe_tls(
                "127.0.0.1",
                srv.port,
                "example.com",
                "0" * 64,
                trust_ssl_context=trust_ctx,
                timeout_seconds=0.15,
                initial_backoff_seconds=0.03,
            )
        assert "fingerprint mismatch" in fp_exc.value.last_error

        with pytest.raises(TlsProbeError) as ca_exc:
            await probe_tls(
                "127.0.0.1",
                srv.port,
                "example.com",
                fp,
                trust_ssl_context=wrong_trust_ctx,
                timeout_seconds=0.15,
                initial_backoff_seconds=0.03,
            )
        assert ca_exc.value.attempts >= 1

        with pytest.raises(TlsProbeError) as host_exc:
            await probe_tls(
                "127.0.0.1",
                srv.port,
                "wrong.example.com",
                fp,
                trust_ssl_context=trust_ctx,
                timeout_seconds=0.15,
                initial_backoff_seconds=0.03,
            )
        assert host_exc.value.attempts >= 1

        future_clock = datetime.now(UTC) + timedelta(days=365)
        with pytest.raises(TlsProbeError) as exp_exc:
            await probe_tls(
                "127.0.0.1",
                srv.port,
                "example.com",
                fp,
                trust_ssl_context=trust_ctx,
                timeout_seconds=0.15,
                initial_backoff_seconds=0.03,
                clock=lambda: future_clock,
            )
        assert "validity window" in exp_exc.value.last_error


def test_importing_tls_probe_does_not_load_controller_dependencies() -> None:
    check = (
        "import sys, certguard.agent.tls_probe; "
        "forbidden = {'sqlalchemy', 'fastapi', 'aiosqlite'}; "
        "loaded = sorted(m for m in forbidden if m in sys.modules); "
        "assert not loaded, loaded"
    )
    result = subprocess.run(
        [sys.executable, "-c", check],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout


def test_tls_probe_ipv6_brackets_and_unspecified_addresses() -> None:
    import ipaddress

    from certguard.agent.tls_probe import cert_matches_hostname, map_probe_connect_host

    assert map_probe_connect_host("::") == "::1"
    assert map_probe_connect_host("::0") == "::1"
    assert map_probe_connect_host("0:0:0:0:0:0:0:0") == "::1"
    assert map_probe_connect_host("[::]") == "::1"

    ca_key, ca_cert, _ = _generate_ca()
    now = datetime.now(UTC).replace(microsecond=0)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "::1")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("::1"))]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    assert cert_matches_hostname(cert, "::1") is True
    assert cert_matches_hostname(cert, "[::1]") is True
