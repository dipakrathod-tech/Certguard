from __future__ import annotations

import asyncio
import errno
import hashlib
import hmac
import json
import logging
import os
import re
import ssl
import stat
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import websockets
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from websockets.asyncio.client import ClientConnection as WsClientConnection
from websockets.asyncio.client import connect as ws_connect
from websockets.datastructures import HeadersLike

from certguard.agent.adapters.base import (
    ServiceAdapter,
    UnknownAdapterError,
    resolve_adapter,
)
from certguard.agent.state import InstanceStore
from certguard.agent.tls_probe import probe_tls
from certguard.protocol.errors import ProtocolError
from certguard.protocol.messages import (
    DeploymentReported,
    InstanceDesiredState,
    parse_controller_message,
)

logger = logging.getLogger(__name__)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class AgentClientError(Exception):
    """Base error for agent enrollment, re-enrollment, and WebSocket sync failures."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class TlsPinMismatchError(AgentClientError):
    """Raised when the controller TLS leaf SPKI SHA-256 does not match the pin."""


class JoinTokenError(AgentClientError):
    """Raised when join token input violates security constraints."""


@dataclass(frozen=True, slots=True)
class SystemRootsPin:
    """Verify the controller HTTPS certificate using system CA roots."""


@dataclass(frozen=True, slots=True)
class CaCertFilePin:
    """Verify the controller HTTPS certificate against a pinned CA PEM file."""

    ca_cert_path: Path


@dataclass(frozen=True, slots=True)
class SpkiSha256Pin:
    """Verify the controller leaf SPKI SHA-256 before transmitting any request bytes."""

    spki_sha256: str

    def __post_init__(self) -> None:
        normalized = normalize_spki_pin(self.spki_sha256)
        object.__setattr__(self, "spki_sha256", normalized)


type ControllerPinConfig = SystemRootsPin | CaCertFilePin | SpkiSha256Pin


def normalize_spki_pin(raw: str) -> str:
    """Normalize a hex SPKI SHA-256 pin (allowing optional sha256: prefix and colons)."""
    cleaned = raw.strip().lower()
    cleaned = cleaned.removeprefix("sha256:")
    cleaned = cleaned.replace(":", "")
    if _SHA256_HEX_RE.fullmatch(cleaned) is None:
        raise ValueError("spki_sha256 pin must be a 64-character hex SHA-256 digest")
    return cleaned


def cert_spki_sha256(der_cert: bytes) -> str:
    """Compute the lowercase hex SHA-256 digest of a DER certificate's SPKI."""
    cert = x509.load_der_x509_certificate(der_cert)
    spki_der = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki_der).hexdigest()


def read_join_token(*, token_stdin: bool, token_file: Path | None) -> str:
    """Read AgentJoinToken strictly from stdin or a mode-0600 file."""
    if token_stdin == (token_file is not None):
        raise JoinTokenError("specify exactly one of --token-stdin or --token-file")
    if token_stdin:
        import sys

        raw = sys.stdin.read()
    else:
        assert token_file is not None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(str(token_file), flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise JoinTokenError("join token file must not be a symlink") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise JoinTokenError("join token file must be a regular file")
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise JoinTokenError(
                    "join token file must not be readable by group or others (use 0600)"
                )
        except BaseException:
            os.close(fd)
            raise
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            raw = handle.read()

    token = raw.strip()
    if not token:
        raise JoinTokenError("join token must not be empty")
    return token


def _fsync_dir(directory: Path) -> None:
    fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write_file(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{uuid4().hex}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        with suppress(OSError):
            tmp_path.unlink()
        raise
    os.close(fd)
    os.replace(tmp_path, path)
    _fsync_dir(path.parent)


def _build_ssl_context(
    pin: ControllerPinConfig,
    *,
    client_cert_path: Path | None = None,
    client_key_path: Path | None = None,
) -> ssl.SSLContext:
    if isinstance(pin, SystemRootsPin):
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    elif isinstance(pin, CaCertFilePin):
        ctx = ssl.create_default_context(
            ssl.Purpose.SERVER_AUTH,
            cafile=str(pin.ca_cert_path),
        )
    elif isinstance(pin, SpkiSha256Pin):
        # SPKI pinning verifies the leaf public key hash immediately after handshake
        # before any HTTP request body or WebSocket upgrade frame is transmitted.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        raise TypeError(f"unsupported pin configuration: {type(pin).__name__}")

    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if client_cert_path is not None and client_key_path is not None:
        ctx.load_cert_chain(str(client_cert_path), str(client_key_path))
    return ctx


def _verify_spki_if_pinned(
    ssl_obj: ssl.SSLObject | None,
    pin: ControllerPinConfig,
    *,
    now: datetime | None = None,
) -> None:
    if not isinstance(pin, SpkiSha256Pin):
        return
    if ssl_obj is None:
        raise TlsPinMismatchError("TLS connection did not expose an SSLObject")
    der_cert = ssl_obj.getpeercert(binary_form=True)
    if not isinstance(der_cert, bytes) or not der_cert:
        raise TlsPinMismatchError("controller did not present a TLS certificate")
    cert = x509.load_der_x509_certificate(der_cert)
    current = (now if now is not None else datetime.now(UTC)).astimezone(UTC)
    if not (cert.not_valid_before_utc <= current < cert.not_valid_after_utc):
        raise TlsPinMismatchError(
            "controller TLS certificate is outside its validity window "
            f"({cert.not_valid_before_utc.isoformat()} to {cert.not_valid_after_utc.isoformat()})"
        )
    actual = cert_spki_sha256(der_cert)
    if not hmac.compare_digest(actual, pin.spki_sha256):
        raise TlsPinMismatchError(
            f"controller SPKI pin mismatch: expected {pin.spki_sha256}, got {actual}"
        )


def _format_url_host(host: str) -> str:
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        return f"[{host}]"
    return host


def _parse_https_url(controller_url: str) -> tuple[str, int, str]:
    parsed = urlsplit(controller_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise AgentClientError("controller_url must be an https:// URL")
    port = parsed.port if parsed.port is not None else 443
    base_path = parsed.path.rstrip("/")
    return parsed.hostname, port, base_path


async def _pinned_https_post_json(
    controller_url: str,
    endpoint_path: str,
    payload: dict[str, Any],
    *,
    pin: ControllerPinConfig,
    client_cert_path: Path | None = None,
    client_key_path: Path | None = None,
    timeout_seconds: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    host, port, base_path = _parse_https_url(controller_url)
    full_path = f"{base_path}{endpoint_path}"
    ssl_ctx = _build_ssl_context(
        pin,
        client_cert_path=client_cert_path,
        client_key_path=client_key_path,
    )
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ssl_ctx, server_hostname=host),
        timeout=timeout_seconds,
    )
    try:
        _verify_spki_if_pinned(writer.get_extra_info("ssl_object"), pin)
        body = json.dumps(payload).encode("utf-8")
        formatted_host = _format_url_host(host)
        host_header = f"{formatted_host}:{port}" if port != 443 else formatted_host
        request_bytes = (
            f"POST {full_path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body
        writer.write(request_bytes)
        await asyncio.wait_for(writer.drain(), timeout=timeout_seconds)

        try:
            head_bytes = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"),
                timeout=timeout_seconds,
            )
            head_lines = head_bytes.decode("latin-1").split("\r\n")
            status_parts = head_lines[0].split(" ", 2)
            if len(status_parts) < 2:
                raise AgentClientError(f"malformed HTTP status line: {head_lines[0]!r}")
            status_code = int(status_parts[1])
            headers: dict[str, str] = {}
            for line in head_lines[1:]:
                if not line:
                    continue
                name, _, value = line.partition(":")
                headers[name.strip().lower()] = value.strip()

            if "chunked" in headers.get("transfer-encoding", "").lower():
                chunks: list[bytes] = []
                while True:
                    size_line = await asyncio.wait_for(reader.readline(), timeout=timeout_seconds)
                    size = int(size_line.strip().split(b";", 1)[0], 16)
                    if size == 0:
                        break
                    chunks.append(
                        await asyncio.wait_for(reader.readexactly(size), timeout=timeout_seconds)
                    )
                    await asyncio.wait_for(reader.readexactly(2), timeout=timeout_seconds)
                resp_body = b"".join(chunks)
            elif "content-length" in headers:
                content_len = int(headers["content-length"])
                if content_len < 0:
                    raise ValueError("negative content-length")
                resp_body = await asyncio.wait_for(
                    reader.readexactly(content_len),
                    timeout=timeout_seconds,
                )
            else:
                resp_body = await asyncio.wait_for(reader.read(), timeout=timeout_seconds)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError) as exc:
            raise AgentClientError(f"malformed or truncated HTTP response: {exc}") from exc
    finally:
        writer.close()
        with suppress(OSError, ssl.SSLError, TimeoutError):
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)

    try:
        parsed_body = json.loads(resp_body.decode("utf-8")) if resp_body else {}
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AgentClientError(f"invalid JSON response from controller: {exc}") from exc
    if not isinstance(parsed_body, dict):
        raise AgentClientError("controller response must be a JSON object")
    return status_code, parsed_body


def _generate_agent_csr(hostname: str) -> tuple[str, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname[:64])]))
        .sign(key, hashes.SHA256())
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return csr_pem, key_pem


@dataclass(frozen=True, slots=True)
class AgentIdentity:
    """Persisted mTLS identity metadata for an enrolled agent."""

    agent_id: str
    hostname: str
    client_cert_path: Path
    client_key_path: Path
    agent_ca_cert_path: Path
    cert_not_before: datetime
    cert_not_after: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "cert_not_before": self.cert_not_before.astimezone(UTC).isoformat(),
            "cert_not_after": self.cert_not_after.astimezone(UTC).isoformat(),
        }

    @classmethod
    def load(cls, state_dir: Path) -> AgentIdentity:
        data = json.loads((state_dir / "identity.json").read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise AgentClientError("identity.json must contain a JSON object")
        not_before = datetime.fromisoformat(str(data["cert_not_before"])).astimezone(UTC)
        not_after = datetime.fromisoformat(str(data["cert_not_after"])).astimezone(UTC)
        return cls(
            agent_id=str(data["agent_id"]),
            hostname=str(data["hostname"]),
            client_cert_path=state_dir / "agent.crt",
            client_key_path=state_dir / "agent.key",
            agent_ca_cert_path=state_dir / "agent-ca.crt",
            cert_not_before=not_before,
            cert_not_after=not_after,
        )


def _write_staged_file(path: Path, data: bytes, mode: int) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        with suppress(OSError):
            path.unlink()
        raise
    os.close(fd)


def _persist_identity(
    state_dir: Path,
    *,
    agent_id: str,
    hostname: str,
    client_cert_pem: bytes,
    client_key_pem: bytes,
    agent_ca_cert_pem: bytes,
) -> AgentIdentity:
    try:
        cert = x509.load_pem_x509_certificate(client_cert_pem)
    except ValueError as exc:
        raise AgentClientError(f"invalid client certificate PEM: {exc}") from exc
    try:
        private_key = serialization.load_pem_private_key(client_key_pem, password=None)
    except (TypeError, ValueError) as exc:
        raise AgentClientError(f"invalid client private key PEM: {exc}") from exc
    try:
        x509.load_pem_x509_certificate(agent_ca_cert_pem)
    except ValueError as exc:
        raise AgentClientError(f"invalid agent CA certificate PEM: {exc}") from exc

    cert_spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_spki = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if cert_spki != key_spki:
        raise AgentClientError("received client certificate does not match private key")

    state_dir.mkdir(parents=True, exist_ok=True)
    identity = AgentIdentity(
        agent_id=agent_id,
        hostname=hostname,
        client_cert_path=state_dir / "agent.crt",
        client_key_path=state_dir / "agent.key",
        agent_ca_cert_path=state_dir / "agent-ca.crt",
        cert_not_before=cert.not_valid_before_utc,
        cert_not_after=cert.not_valid_after_utc,
    )
    identity_bytes = (
        json.dumps(identity.to_dict(), sort_keys=True, indent=2).encode("utf-8") + b"\n"
    )
    files: list[tuple[str, bytes, int]] = [
        ("agent.key", client_key_pem, 0o600),
        ("agent.crt", client_cert_pem, 0o644),
        ("agent-ca.crt", agent_ca_cert_pem, 0o644),
        ("identity.json", identity_bytes, 0o644),
    ]
    token = uuid4().hex
    staged: list[tuple[Path, Path]] = []
    backups: list[tuple[Path, Path]] = []
    try:
        for name, data, mode in files:
            target = state_dir / name
            tmp_path = state_dir / f".{name}.{token}.tmp"
            _write_staged_file(tmp_path, data, mode)
            staged.append((tmp_path, target))
            if target.exists():
                bak_path = state_dir / f".{name}.{token}.bak"
                _write_staged_file(bak_path, target.read_bytes(), mode)
                backups.append((bak_path, target))
    except BaseException:
        for tmp_path, _ in staged:
            with suppress(OSError):
                tmp_path.unlink()
        for bak_path, _ in backups:
            with suppress(OSError):
                bak_path.unlink()
        raise

    replaced: list[Path] = []
    backup_map = {target: bak_path for bak_path, target in backups}
    try:
        for tmp_path, target in staged:
            os.replace(tmp_path, target)
            replaced.append(target)
    except BaseException:
        preserved_backups: set[Path] = set()
        for target in reversed(replaced):
            bak_path_opt = backup_map.get(target)
            if bak_path_opt is not None and bak_path_opt.exists():
                try:
                    os.replace(bak_path_opt, target)
                except OSError:
                    preserved_backups.add(bak_path_opt)
            else:
                with suppress(OSError):
                    target.unlink()
        for tmp_path, _ in staged:
            with suppress(OSError):
                tmp_path.unlink()
        for bak_path, _ in backups:
            if bak_path not in preserved_backups:
                with suppress(OSError):
                    bak_path.unlink()
        with suppress(OSError):
            _fsync_dir(state_dir)
        raise

    for bak_path, _ in backups:
        with suppress(OSError):
            bak_path.unlink()
    _fsync_dir(state_dir)
    return identity


async def enroll_agent_client(
    controller_url: str,
    *,
    pin: ControllerPinConfig,
    join_token: str,
    state_dir: Path,
    hostname: str,
    supported_adapters: Sequence[str] = ("nginx",),
    timeout_seconds: float = 15.0,
) -> AgentIdentity:
    """Enroll with the controller using pinned TLS and a single-use join token."""
    csr_pem, key_pem = _generate_agent_csr(hostname)
    status_code, body = await _pinned_https_post_json(
        controller_url,
        "/api/agents/enroll",
        {
            "join_token": join_token,
            "hostname": hostname,
            "csr_pem": csr_pem,
            "supported_adapters": list(supported_adapters),
        },
        pin=pin,
        timeout_seconds=timeout_seconds,
    )
    if status_code != 200:
        raise AgentClientError(
            f"enroll failed with HTTP {status_code}: {body.get('detail', body)}",
            status_code=status_code,
        )
    return _persist_identity(
        state_dir,
        agent_id=str(body["agent_id"]),
        hostname=hostname,
        client_cert_pem=str(body["client_cert_pem"]).encode("ascii"),
        client_key_pem=key_pem,
        agent_ca_cert_pem=str(body["agent_ca_cert_pem"]).encode("ascii"),
    )


async def reenroll_agent_client(
    controller_url: str,
    *,
    pin: ControllerPinConfig,
    state_dir: Path,
    identity: AgentIdentity,
    timeout_seconds: float = 15.0,
) -> AgentIdentity:
    """Renew the agent mTLS certificate over the existing identity without risking old keys."""
    csr_pem, new_key_pem = _generate_agent_csr(identity.hostname)
    status_code, body = await _pinned_https_post_json(
        controller_url,
        "/api/agents/reenroll",
        {"csr_pem": csr_pem},
        pin=pin,
        client_cert_path=identity.client_cert_path,
        client_key_path=identity.client_key_path,
        timeout_seconds=timeout_seconds,
    )
    if status_code != 200:
        raise AgentClientError(
            f"reenroll failed with HTTP {status_code}: {body.get('detail', body)}",
            status_code=status_code,
        )
    return _persist_identity(
        state_dir,
        agent_id=str(body["agent_id"]),
        hostname=identity.hostname,
        client_cert_pem=str(body["client_cert_pem"]).encode("ascii"),
        client_key_pem=new_key_pem,
        agent_ca_cert_pem=str(body["agent_ca_cert_pem"]).encode("ascii"),
    )


def should_reenroll(
    identity: AgentIdentity,
    *,
    now: datetime,
    renew_fraction: float = 1.0 / 3.0,
) -> bool:
    """Return True when remaining agent cert lifetime is <= renew_fraction of validity."""
    current = now.astimezone(UTC)
    total = (identity.cert_not_after - identity.cert_not_before).total_seconds()
    remaining = (identity.cert_not_after - current).total_seconds()
    if total <= 0:
        return True
    return remaining <= total * renew_fraction


def _ws_url_from_https(controller_url: str) -> str:
    host, port, base_path = _parse_https_url(controller_url)
    return f"wss://{_format_url_host(host)}:{port}{base_path}/api/agents/ws"


class _NoRedirectWsConnect(ws_connect):
    """WebSocket connect subclass that refuses HTTP redirects."""

    def process_redirect(self, exc: Exception) -> Exception | str:
        return exc


def _make_pinned_ws_connection_type(
    pin: ControllerPinConfig,
    *,
    clock: Callable[[], datetime] | None = None,
) -> type[WsClientConnection]:
    class _PinnedWsClientConnection(WsClientConnection):
        async def handshake(
            self,
            additional_headers: HeadersLike | None = None,
            user_agent_header: str | None = None,
        ) -> None:
            now = clock() if clock is not None else None
            _verify_spki_if_pinned(
                self.transport.get_extra_info("ssl_object"),
                pin,
                now=now,
            )
            await super().handshake(additional_headers, user_agent_header)

    return _PinnedWsClientConnection


async def _sleep_with_stop(stop_event: asyncio.Event | None, delay: float) -> None:
    if stop_event is None:
        await asyncio.sleep(delay)
    elif not stop_event.is_set():
        with suppress(TimeoutError):
            await asyncio.wait_for(stop_event.wait(), timeout=delay)


def _ws_close_info(exc: websockets.ConnectionClosed) -> tuple[int | None, str]:
    rcvd = exc.rcvd
    if rcvd is None:
        return None, ""
    return rcvd.code, rcvd.reason.lower()


class AgentRunner:
    """Runs startup recovery, auto re-enrollment, and outbound mTLS WebSocket sync."""

    def __init__(
        self,
        controller_url: str,
        *,
        pin: ControllerPinConfig,
        state_dir: Path,
        instance_store: InstanceStore,
        adapters: Mapping[str, ServiceAdapter],
        probe_trust_ssl_context: ssl.SSLContext | None = None,
        probe_timeout_seconds: float = 10.0,
        probe_initial_backoff_seconds: float = 0.05,
        probe_max_backoff_seconds: float = 0.5,
        initial_backoff_seconds: float = 0.5,
        max_backoff_seconds: float = 30.0,
        reenroll_check_interval_seconds: float = 60.0,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._controller_url = controller_url
        self._pin = pin
        self._state_dir = state_dir
        self._instance_store = instance_store
        self._adapters = dict(adapters)
        self._probe_trust_ssl_context = probe_trust_ssl_context
        self._probe_timeout_seconds = probe_timeout_seconds
        self._probe_initial_backoff_seconds = probe_initial_backoff_seconds
        self._probe_max_backoff_seconds = probe_max_backoff_seconds
        self._initial_backoff_seconds = initial_backoff_seconds
        self._max_backoff_seconds = max_backoff_seconds
        self._reenroll_check_interval_seconds = reenroll_check_interval_seconds
        self._clock: Callable[[], datetime] = clock if clock is not None else lambda: datetime.now(UTC)
        self._pending_reports: list[DeploymentReported] = []

    def _make_probe_fn(self) -> Callable[[str, int, str, str, tuple[str, ...]], Any]:
        async def _probe(
            host: str,
            port: int,
            sni: str,
            expected_fp: str,
            required_ids: tuple[str, ...],
        ) -> Any:
            return await probe_tls(
                host,
                port,
                sni,
                expected_fp,
                expected_identifiers=required_ids,
                trust_ssl_context=self._probe_trust_ssl_context,
                timeout_seconds=self._probe_timeout_seconds,
                initial_backoff_seconds=self._probe_initial_backoff_seconds,
                max_backoff_seconds=self._probe_max_backoff_seconds,
                clock=self._clock,
            )

        return _probe

    def _queue_pending_report(self, report: DeploymentReported) -> None:
        key = (report.instance_id, report.deployment_epoch)
        if any((r.instance_id, r.deployment_epoch) == key for r in self._pending_reports):
            return
        self._pending_reports.append(report)

    async def run_startup_recovery(self) -> list[DeploymentReported]:
        """Probe and settle in-progress instances and reload durable unsent reports."""
        reports: list[DeploymentReported] = []
        in_progress = self._instance_store.list_in_progress_instances()
        if in_progress:
            probe_fn = self._make_probe_fn()
            default_adapter = next(iter(self._adapters.values()), None)
            for instance_id in in_progress:
                adapter_name = self._instance_store.get_recovery_adapter(instance_id)
                if adapter_name is not None:
                    try:
                        adapter = resolve_adapter(adapter_name, self._adapters)
                    except UnknownAdapterError:
                        logger.error(
                            "recovery adapter %r not configured for instance %s",
                            adapter_name,
                            instance_id,
                        )
                        continue
                elif default_adapter is not None:
                    adapter = default_adapter
                else:
                    raise AgentClientError(
                        f"no service adapter configured to recover instance {instance_id}"
                    )
                report = await self._instance_store.recover_in_progress(
                    instance_id,
                    adapter,
                    probe_fn,
                )
                if report is not None:
                    reports.append(report)
                    self._queue_pending_report(report)
        for durable in self._instance_store.list_pending_reports():
            self._queue_pending_report(durable)
        return reports

    async def _flush_pending_reports(self, ws: Any) -> None:
        while self._pending_reports:
            pending = self._pending_reports[0]
            await ws.send(pending.model_dump_json())
            self._pending_reports.pop(0)
            with suppress(OSError, ValueError, TypeError):
                self._instance_store.clear_pending_report(
                    pending.instance_id,
                    pending.deployment_epoch,
                )

    async def _handle_instance(
        self,
        ws: Any,
        inst: InstanceDesiredState,
    ) -> None:
        if inst.csr is not None:
            adapter_for_key = next(iter(self._adapters.values()), None)
            key_group = adapter_for_key.key_group if adapter_for_key is not None else None
            try:
                csr_msg = self._instance_store.prepare_csr(
                    inst.instance_id,
                    inst.csr,
                    key_group=key_group,
                )
            except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                logger.exception("failed to prepare CSR for instance %s", inst.instance_id)
                csr_msg = None
            if csr_msg is not None:
                await ws.send(csr_msg.model_dump_json())

        if inst.deploy is not None:
            try:
                adapter = resolve_adapter(inst.deploy.adapter, self._adapters)
            except UnknownAdapterError as exc:
                report: DeploymentReported | None = DeploymentReported(
                    instance_id=inst.instance_id,
                    generation=inst.deploy.generation,
                    deployment_epoch=inst.deploy.deployment_epoch,
                    outcome="rejected_validation",
                    logs=str(exc),
                )
            else:
                try:
                    report = await self._instance_store.apply_deploy(
                        inst.instance_id,
                        inst.deploy,
                        adapter,
                        self._make_probe_fn(),
                    )
                except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                    logger.exception("failed to apply deploy for instance %s", inst.instance_id)
                    report = None
            if report is not None:
                self._queue_pending_report(report)
                await self._flush_pending_reports(ws)

    async def _open_websocket(self, identity: AgentIdentity) -> Any:
        ws_url = _ws_url_from_https(self._controller_url)
        ssl_ctx = _build_ssl_context(
            self._pin,
            client_cert_path=identity.client_cert_path,
            client_key_path=identity.client_key_path,
        )
        return await _NoRedirectWsConnect(
            ws_url,
            ssl=ssl_ctx,
            open_timeout=10.0,
            ping_interval=20.0,
            ping_timeout=20.0,
            create_connection=_make_pinned_ws_connection_type(self._pin, clock=self._clock),
        )

    async def run(self, stop_event: asyncio.Event | None = None) -> None:
        await self.run_startup_recovery()
        delay = self._initial_backoff_seconds
        force_reenroll = False

        while stop_event is None or not stop_event.is_set():
            identity = AgentIdentity.load(self._state_dir)
            if force_reenroll or should_reenroll(identity, now=self._clock()):
                try:
                    identity = await reenroll_agent_client(
                        self._controller_url,
                        pin=self._pin,
                        state_dir=self._state_dir,
                        identity=identity,
                    )
                    force_reenroll = False
                except AgentClientError as exc:
                    if exc.status_code == 403 and "revoked" in str(exc).lower():
                        logger.error("agent identity revoked during reenroll: %s", exc)
                        return
                    logger.warning("agent reenroll failed: %s", exc)
                except (OSError, ssl.SSLError, TimeoutError) as exc:
                    logger.warning("agent reenroll network error: %s", exc)

            try:
                ws = await self._open_websocket(identity)
            except (
                OSError,
                ssl.SSLError,
                TimeoutError,
                TlsPinMismatchError,
                websockets.WebSocketException,
            ) as exc:
                if isinstance(exc, websockets.InvalidStatus):
                    body_text = exc.response.body.decode("utf-8", errors="ignore").lower()
                    if exc.response.status_code == 403 and "revoked" in body_text:
                        logger.error("agent rejected with HTTP 403 (revoked) during WS connect")
                        return
                    if exc.response.status_code in {401, 403}:
                        # Uvicorn turns pre-accept WS 1008 closes into HTTP 403 without the
                        # close reason; retry reenroll so lost-response rotations recover and
                        # revocations receive an authoritative HTTP 403 detail from /reenroll.
                        force_reenroll = True
                if stop_event is not None and stop_event.is_set():
                    break
                await _sleep_with_stop(stop_event, delay)
                delay = min(delay * 2.0, self._max_backoff_seconds)
                continue

            received_message = False
            try:
                await self._flush_pending_reports(ws)

                while stop_event is None or not stop_event.is_set():
                    if should_reenroll(identity, now=self._clock()):
                        force_reenroll = True
                        break
                    recv_task = asyncio.create_task(ws.recv())
                    stop_task = (
                        asyncio.create_task(stop_event.wait())
                        if stop_event is not None
                        else None
                    )
                    wait_set = {recv_task, stop_task} if stop_task is not None else {recv_task}
                    try:
                        done, _ = await asyncio.wait(
                            wait_set,
                            timeout=self._reenroll_check_interval_seconds,
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                    finally:
                        # Cancel and await any unfinished helper tasks even if this task
                        # itself is cancelled mid-wait.
                        remaining = [t for t in wait_set if not t.done()]
                        for task in remaining:
                            task.cancel()
                        if remaining:
                            await asyncio.gather(*remaining, return_exceptions=True)
                        for task in wait_set:
                            if task.done() and not task.cancelled():
                                task.exception()

                    if stop_task is not None and stop_task in done:
                        break
                    if not done:
                        continue
                    raw = recv_task.result()

                    received_message = True
                    delay = self._initial_backoff_seconds
                    try:
                        message = parse_controller_message(raw)
                    except ProtocolError:
                        continue
                    for inst in message.instances:
                        await self._handle_instance(ws, inst)
            except websockets.ConnectionClosed as exc:
                code, reason = _ws_close_info(exc)
                if code == 1008 and "revoked" in reason:
                    logger.error("agent WebSocket closed due to revocation: %s", reason)
                    return
                if code == 1008 and "superseded" in reason:
                    force_reenroll = True
                if stop_event is not None and stop_event.is_set():
                    break
                await _sleep_with_stop(stop_event, delay)
                if not received_message:
                    delay = min(delay * 2.0, self._max_backoff_seconds)
                continue
            except (OSError, ssl.SSLError):
                if stop_event is not None and stop_event.is_set():
                    break
                await _sleep_with_stop(stop_event, delay)
                if not received_message:
                    delay = min(delay * 2.0, self._max_backoff_seconds)
                continue
            finally:
                with suppress(Exception):
                    await ws.close()
