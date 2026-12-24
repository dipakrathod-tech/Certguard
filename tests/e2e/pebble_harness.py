from __future__ import annotations

import asyncio
import hashlib
import os
import socket
import ssl
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Self
from uuid import uuid4

import dns.asyncresolver
import dns.exception
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certguard.agent.adapters.base import AdapterResult
from certguard.agent.client import cert_spki_sha256
from certguard.controller.dns.caa import CaaQueryResponse
from certguard.controller.dns.solver import (
    DnsApiError,
    DnsRecordRef,
    normalize_dns_name,
)

PEBBLE_DIRECTORY_URL = "https://127.0.0.1:14000/dir"
PEBBLE_MGMT_URL = "https://127.0.0.1:15000"
CHALLTESTSRV_MGMT_URL = "http://127.0.0.1:8055"
CHALLTESTSRV_DNS_HOST = "127.0.0.1"
CHALLTESTSRV_DNS_PORT = 8053


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def generate_controller_tls(dns_names: tuple[str, ...]) -> tuple[bytes, bytes, bytes, str]:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Certguard E2E CA")])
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
            x509.SubjectAlternativeName([x509.DNSName(name) for name in dns_names]),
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


async def fetch_pebble_root_ca_pem(mgmt_url: str = PEBBLE_MGMT_URL) -> bytes:
    async with httpx.AsyncClient(verify=False, timeout=10.0) as client:
        resp = await client.get(f"{mgmt_url.rstrip('/')}/roots/0")
        resp.raise_for_status()
        return resp.content


async def fetch_pebble_wfe_ca_pem() -> bytes:
    override = os.environ.get("PEBBLE_WFE_CA_PATH")
    if override:
        return Path(override).read_bytes()
    import tempfile

    compose_file = Path(__file__).resolve().parent / "docker-compose.pebble.yml"
    with tempfile.TemporaryDirectory() as tmpdir:
        dest = Path(tmpdir) / "pebble.minica.pem"
        proc = await asyncio.create_subprocess_exec(
            "docker",
            "compose",
            "-f",
            str(compose_file),
            "cp",
            "pebble:/test/certs/pebble.minica.pem",
            str(dest),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await proc.communicate()
        if proc.returncode != 0:
            raise RuntimeError(
                f"failed to copy pebble.minica.pem: {stderr.decode('utf-8', errors='replace')}"
            )
        return dest.read_bytes()


async def allow_all_caa(_domain: str) -> CaaQueryResponse:
    return CaaQueryResponse(records=(), dnssec_authenticated=False)


class ChallTestSrvSolver:
    """Test-only ChallengeSolver backed by pebble-challtestsrv HTTP management API."""

    def __init__(
        self,
        *,
        mgmt_url: str = CHALLTESTSRV_MGMT_URL,
        dns_host: str = CHALLTESTSRV_DNS_HOST,
        dns_port: int = CHALLTESTSRV_DNS_PORT,
    ) -> None:
        self._mgmt_url = mgmt_url.rstrip("/")
        self._dns_host = dns_host
        self._dns_port = dns_port
        self._client = httpx.AsyncClient(timeout=10.0)
        self._values: dict[str, set[str]] = {}
        self.poison_value = False
        self.fail_present = False
        self.presented_count = 0
        self.cleaned_count = 0

    async def aclose(self) -> None:
        await self._client.aclose()

    async def register_cname(self, domain: str, delegated_target: str) -> None:
        base = normalize_dns_name(domain).removeprefix("*.")
        host = f"_acme-challenge.{base}."
        target = f"{normalize_dns_name(delegated_target)}."
        resp = await self._client.post(
            f"{self._mgmt_url}/set-cname",
            json={"host": host, "target": target},
        )
        resp.raise_for_status()

    async def _sync_txt(self, fqdn: str, values: set[str]) -> None:
        resp = await self._client.post(
            f"{self._mgmt_url}/clear-txt",
            json={"host": fqdn},
        )
        resp.raise_for_status()
        for value in sorted(values):
            add = await self._client.post(
                f"{self._mgmt_url}/set-txt",
                json={"host": fqdn, "value": value},
            )
            add.raise_for_status()

    async def present(self, record_name: str, record_value: str) -> DnsRecordRef:
        if self.fail_present:
            raise DnsApiError("forced challtestsrv present failure")
        normalized = normalize_dns_name(record_name)
        fqdn = f"{normalized}."
        effective_value = "wrong-token-value" if self.poison_value else record_value
        active = self._values.setdefault(normalized, set())
        active.add(effective_value)
        await self._sync_txt(fqdn, active)
        self.presented_count += 1
        return DnsRecordRef(
            zone_id="challtestsrv",
            record_id=uuid4().hex,
            record_name=normalized,
            record_value=effective_value,
        )

    async def verify_propagation(self, record_name: str, record_value: str) -> bool:
        normalized = normalize_dns_name(record_name)
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = [self._dns_host]
        resolver.port = self._dns_port
        try:
            answers = await resolver.resolve(f"{normalized}.", "TXT")
        except (dns.exception.DNSException, OSError):
            return False
        values = {
            "".join(part.decode("utf-8") for part in rdata.strings) for rdata in answers
        }
        return record_value in values or self.poison_value

    async def cleanup(self, ref: DnsRecordRef) -> None:
        normalized = normalize_dns_name(ref.record_name)
        active = self._values.get(normalized)
        if active is None:
            return
        active.discard(ref.record_value)
        await self._sync_txt(f"{normalized}.", active)
        if not active:
            self._values.pop(normalized, None)
        self.cleaned_count += 1


class LiveTlsServer:
    """Loopback TLS server holding one active SSLContext until reload() is called."""

    def __init__(self, current_dir: Path, initial_cert_pem: bytes, initial_key_pem: bytes) -> None:
        self._current_dir = current_dir
        self._ctx = self._build_ctx_from_bytes(initial_cert_pem, initial_key_pem)
        self._server: asyncio.base_events.Server | None = None
        self.port = 0
        self.active_fingerprint = self._fp_from_pem(initial_cert_pem)

    @staticmethod
    def _fp_from_pem(cert_pem: bytes) -> str:
        cert = x509.load_pem_x509_certificate(cert_pem)
        return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()

    @staticmethod
    def _build_ctx_from_bytes(cert_pem: bytes, key_pem: bytes) -> ssl.SSLContext:
        import tempfile

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.TemporaryDirectory() as tmpdir:
            cp = Path(tmpdir) / "fullchain.crt"
            kp = Path(tmpdir) / "private.key"
            cp.write_bytes(cert_pem)
            kp.write_bytes(key_pem)
            ctx.load_cert_chain(str(cp), str(kp))
        return ctx

    def _sni_callback(
        self,
        ssl_object: ssl.SSLObject,
        _server_name: str,
        _initial_ctx: ssl.SSLContext,
    ) -> None:
        ssl_object.context = self._ctx

    def reload(self) -> None:
        cert_pem = (self._current_dir / "fullchain.crt").read_bytes()
        key_pem = (self._current_dir / "private.key").read_bytes()
        self._ctx = self._build_ctx_from_bytes(cert_pem, key_pem)
        self._ctx.sni_callback = self._sni_callback
        self.active_fingerprint = self._fp_from_pem(cert_pem)

    async def __aenter__(self) -> Self:
        self._ctx.sni_callback = self._sni_callback
        self._server = await asyncio.start_server(
            self._handle,
            host="127.0.0.1",
            port=0,
            ssl=self._ctx,
        )
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self

    async def _handle(self, _reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()
        with suppress(OSError, ssl.SSLError):
            await writer.wait_closed()

    async def __aexit__(self, *_: object) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


class LiveServerAdapter:
    """ServiceAdapter reloading a real LiveTlsServer with fault-injection switches."""

    name = "nginx"

    def __init__(self, tls_server: LiveTlsServer) -> None:
        self._tls_server = tls_server
        self.fail_validate = False
        self.fail_reload = False
        self.noop_reload = False
        self.validate_calls = 0
        self.reload_calls = 0

    @property
    def key_group(self) -> str | None:
        return None

    async def validate(self) -> AdapterResult:
        self.validate_calls += 1
        if self.fail_validate:
            return AdapterResult(
                ok=False,
                exit_code=1,
                stdout="",
                stderr="nginx: configuration file test failed",
            )
        return AdapterResult(ok=True, exit_code=0, stdout="syntax is ok", stderr="")

    async def reload(self) -> AdapterResult:
        self.reload_calls += 1
        if self.fail_reload:
            return AdapterResult(
                ok=False,
                exit_code=1,
                stdout="",
                stderr="systemctl reload nginx failed",
            )
        if not self.noop_reload:
            self._tls_server.reload()
        return AdapterResult(ok=True, exit_code=0, stdout="reloaded", stderr="")


def make_bootstrap_tls_pair(hostname: str) -> tuple[bytes, bytes, bytes]:
    return generate_controller_tls((hostname,))[:3]


def pebble_enabled() -> bool:
    return os.environ.get("CERTGUARD_PEBBLE_E2E") == "1"


def unique_domain(prefix: str = "app") -> tuple[str, str]:
    token = uuid4().hex[:8]
    return f"{prefix}-{token}.example.test", f"{prefix}-{token}.acme-verify.test"


async def wait_until(predicate: object, *, timeout: float = 15.0, interval: float = 0.05) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        res = predicate() if callable(predicate) else predicate
        if asyncio.iscoroutine(res):
            res = await res
        if res:
            return
        await asyncio.sleep(interval)
    raise AssertionError(f"condition did not become true within {timeout}s")
