from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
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

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class AgentClientError(Exception):
    """Base error for agent enrollment, re-enrollment, and WebSocket sync failures."""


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
        st = os.stat(token_file)
        if not stat.S_ISREG(st.st_mode):
            raise JoinTokenError("join token file must be a regular file")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise JoinTokenError("join token file must not be readable by group or others (use 0600)")
        raw = token_file.read_text(encoding="utf-8")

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


def _verify_spki_if_pinned(ssl_obj: ssl.SSLObject | None, pin: ControllerPinConfig) -> None:
    if not isinstance(pin, SpkiSha256Pin):
        return
    if ssl_obj is None:
        raise TlsPinMismatchError("TLS connection did not expose an SSLObject")
    der_cert = ssl_obj.getpeercert(binary_form=True)
    if not isinstance(der_cert, bytes) or not der_cert:
        raise TlsPinMismatchError("controller did not present a TLS certificate")
    actual = cert_spki_sha256(der_cert)
    if not hmac.compare_digest(actual, pin.spki_sha256):
        raise TlsPinMismatchError(
            f"controller SPKI pin mismatch: expected {pin.spki_sha256}, got {actual}"
        )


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
        host_header = f"{host}:{port}" if port != 443 else host
        request_bytes = (
            f"POST {full_path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body
        writer.write(request_bytes)
        await asyncio.wait_for(writer.drain(), timeout=timeout_seconds)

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
            resp_body = await asyncio.wait_for(
                reader.readexactly(content_len),
                timeout=timeout_seconds,
            )
        else:
            resp_body = await asyncio.wait_for(reader.read(), timeout=timeout_seconds)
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


def _persist_identity(
    state_dir: Path,
    *,
    agent_id: str,
    hostname: str,
    client_cert_pem: bytes,
    client_key_pem: bytes,
    agent_ca_cert_pem: bytes,
) -> AgentIdentity:
    cert = x509.load_pem_x509_certificate(client_cert_pem)
    _atomic_write_file(state_dir / "agent.key", client_key_pem, 0o600)
    _atomic_write_file(state_dir / "agent.crt", client_cert_pem, 0o644)
    _atomic_write_file(state_dir / "agent-ca.crt", agent_ca_cert_pem, 0o644)
    identity = AgentIdentity(
        agent_id=agent_id,
        hostname=hostname,
        client_cert_path=state_dir / "agent.crt",
        client_key_path=state_dir / "agent.key",
        agent_ca_cert_path=state_dir / "agent-ca.crt",
        cert_not_before=cert.not_valid_before_utc,
        cert_not_after=cert.not_valid_after_utc,
    )
    _atomic_write_file(
        state_dir / "identity.json",
        json.dumps(identity.to_dict(), sort_keys=True, indent=2).encode("utf-8") + b"\n",
        0o644,
    )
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
            f"enroll failed with HTTP {status_code}: {body.get('detail', body)}"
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
            f"reenroll failed with HTTP {status_code}: {body.get('detail', body)}"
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
    return f"wss://{host}:{port}{base_path}/api/agents/ws"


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

    async def run_startup_recovery(self) -> list[DeploymentReported]:
        """Probe and settle any instance with in_progress_epoch set in state.json."""
        reports: list[DeploymentReported] = []
        probe_fn = self._make_probe_fn()
        default_adapter = next(iter(self._adapters.values()))
        for instance_id in self._instance_store.list_in_progress_instances():
            report = await self._instance_store.recover_in_progress(
                instance_id,
                default_adapter,
                probe_fn,
            )
            if report is not None:
                reports.append(report)
                self._pending_reports.append(report)
        return reports

    async def _handle_instance(
        self,
        ws: Any,
        inst: InstanceDesiredState,
    ) -> None:
        if inst.csr is not None:
            adapter_for_key = next(iter(self._adapters.values()), None)
            key_group = adapter_for_key.key_group if adapter_for_key is not None else None
            csr_msg = self._instance_store.prepare_csr(
                inst.instance_id,
                inst.csr,
                key_group=key_group,
            )
            await ws.send(csr_msg.model_dump_json())

        if inst.deploy is not None:
            try:
                adapter = resolve_adapter(inst.deploy.adapter, self._adapters)
            except UnknownAdapterError as exc:
                report = DeploymentReported(
                    instance_id=inst.instance_id,
                    generation=inst.deploy.generation,
                    deployment_epoch=inst.deploy.deployment_epoch,
                    outcome="rejected_validation",
                    logs=str(exc),
                )
            else:
                report = await self._instance_store.apply_deploy(
                    inst.instance_id,
                    inst.deploy,
                    adapter,
                    self._make_probe_fn(),
                )
            await ws.send(report.model_dump_json())

    async def _open_websocket(self, identity: AgentIdentity) -> Any:
        ws_url = _ws_url_from_https(self._controller_url)
        ssl_ctx = _build_ssl_context(
            self._pin,
            client_cert_path=identity.client_cert_path,
            client_key_path=identity.client_key_path,
        )
        ws = await websockets.connect(
            ws_url,
            ssl=ssl_ctx,
            open_timeout=10.0,
            ping_interval=20.0,
            ping_timeout=20.0,
        )
        if isinstance(self._pin, SpkiSha256Pin):
            try:
                _verify_spki_if_pinned(ws.transport.get_extra_info("ssl_object"), self._pin)
            except BaseException:
                await ws.close()
                raise
        return ws

    async def run(self, stop_event: asyncio.Event | None = None) -> None:
        await self.run_startup_recovery()
        delay = self._initial_backoff_seconds

        while stop_event is None or not stop_event.is_set():
            identity = AgentIdentity.load(self._state_dir)
            if should_reenroll(identity, now=self._clock()):
                with suppress(AgentClientError, OSError, ssl.SSLError, TimeoutError):
                    identity = await reenroll_agent_client(
                        self._controller_url,
                        pin=self._pin,
                        state_dir=self._state_dir,
                        identity=identity,
                    )

            try:
                ws = await self._open_websocket(identity)
            except (
                OSError,
                ssl.SSLError,
                TimeoutError,
                TlsPinMismatchError,
                websockets.WebSocketException,
            ):
                if stop_event is not None and stop_event.is_set():
                    break
                if stop_event is None:
                    await asyncio.sleep(delay)
                else:
                    with suppress(TimeoutError):
                        await asyncio.wait_for(stop_event.wait(), timeout=delay)
                delay = min(delay * 2.0, self._max_backoff_seconds)
                continue

            delay = self._initial_backoff_seconds
            try:
                while self._pending_reports:
                    pending = self._pending_reports[0]
                    await ws.send(pending.model_dump_json())
                    self._pending_reports.pop(0)

                while stop_event is None or not stop_event.is_set():
                    recv_task = asyncio.create_task(ws.recv())
                    if stop_event is None:
                        raw = await recv_task
                    else:
                        stop_task = asyncio.create_task(stop_event.wait())
                        done, pending_tasks = await asyncio.wait(
                            {recv_task, stop_task},
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                        for task in pending_tasks:
                            task.cancel()
                        await asyncio.gather(*pending_tasks, return_exceptions=True)
                        if stop_task in done:
                            break
                        raw = recv_task.result()

                    try:
                        message = parse_controller_message(raw)
                    except ProtocolError:
                        continue
                    for inst in message.instances:
                        await self._handle_instance(ws, inst)
            except (websockets.ConnectionClosed, OSError, ssl.SSLError):
                continue
            finally:
                with suppress(Exception):
                    await ws.close()
