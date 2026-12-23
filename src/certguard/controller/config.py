from __future__ import annotations

import fcntl
import math
import os
import ssl
import threading
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from certguard.controller.crypto import AgentCA, SecretBox

_AGENT_CA_CONTEXT = b"certguard:agent-ca:key"


@dataclass(frozen=True, slots=True)
class ControllerConfig:
    """Runtime configuration for the Certguard controller."""

    database_url: str = "sqlite+aiosqlite:////data/app.db"
    data_dir: Path = Path("/data")
    host: str = "0.0.0.0"
    port: int = 8443
    acme_directory_url: str | None = None
    ca_domain: str = "letsencrypt.org"
    acme_ssl_ca_path: Path | None = None
    tls_cert_path: Path | None = None
    tls_key_path: Path | None = None
    agent_ca_cert_path: Path | None = None
    agent_ca_key_envelope_path: Path | None = None
    web_dist_dir: Path | None = None
    public_url: str | None = None
    join_token_ttl_seconds: int = 900
    agent_cert_validity_days: int = 30
    revocation_sweep_seconds: float = 5.0
    heartbeat_persist_seconds: float = 30.0
    max_ws_message_bytes: int = 1_048_576

    def __post_init__(self) -> None:
        if isinstance(self.port, bool) or not (1 <= self.port <= 65535):
            raise ValueError("port must be between 1 and 65535")
        if isinstance(self.join_token_ttl_seconds, bool) or self.join_token_ttl_seconds < 1:
            raise ValueError("join_token_ttl_seconds must be >= 1")
        if isinstance(self.agent_cert_validity_days, bool) or self.agent_cert_validity_days < 1:
            raise ValueError("agent_cert_validity_days must be >= 1")
        if isinstance(self.max_ws_message_bytes, bool) or self.max_ws_message_bytes < 1:
            raise ValueError("max_ws_message_bytes must be >= 1")
        for label, value in (
            ("revocation_sweep_seconds", self.revocation_sweep_seconds),
            ("heartbeat_persist_seconds", self.heartbeat_persist_seconds),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError(f"{label} must be a positive finite number")

    @property
    def resolved_agent_ca_cert_path(self) -> Path:
        return (
            self.agent_ca_cert_path
            if self.agent_ca_cert_path is not None
            else self.data_dir / "agent-ca.crt"
        )

    @property
    def resolved_agent_ca_key_envelope_path(self) -> Path:
        return (
            self.agent_ca_key_envelope_path
            if self.agent_ca_key_envelope_path is not None
            else self.data_dir / "agent-ca.key.enc"
        )

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ControllerConfig:
        source = os.environ if env is None else env
        data_dir = Path(source.get("CERTGUARD_DATA_DIR", "/data"))

        def _opt_path(name: str) -> Path | None:
            raw = source.get(name)
            return Path(raw) if raw else None

        return cls(
            database_url=source.get("DATABASE_URL", "sqlite+aiosqlite:////data/app.db"),
            data_dir=data_dir,
            host=source.get("CERTGUARD_HOST", "0.0.0.0"),
            port=int(source.get("CERTGUARD_PORT", "8443")),
            acme_directory_url=source.get("CERTGUARD_ACME_DIRECTORY_URL") or None,
            ca_domain=source.get("CERTGUARD_CA_DOMAIN", "letsencrypt.org"),
            acme_ssl_ca_path=_opt_path("CERTGUARD_ACME_SSL_CA_PATH"),
            tls_cert_path=_opt_path("CERTGUARD_TLS_CERT_PATH"),
            tls_key_path=_opt_path("CERTGUARD_TLS_KEY_PATH"),
            agent_ca_cert_path=_opt_path("CERTGUARD_AGENT_CA_CERT_PATH"),
            agent_ca_key_envelope_path=_opt_path("CERTGUARD_AGENT_CA_KEY_ENVELOPE_PATH"),
            web_dist_dir=_opt_path("CERTGUARD_WEB_DIST_DIR"),
            public_url=(source.get("CERTGUARD_PUBLIC_URL") or "").strip().rstrip("/") or None,
            join_token_ttl_seconds=int(source.get("CERTGUARD_JOIN_TOKEN_TTL_SECONDS", "900")),
            agent_cert_validity_days=int(source.get("CERTGUARD_AGENT_CERT_VALIDITY_DAYS", "30")),
            revocation_sweep_seconds=float(
                source.get("CERTGUARD_REVOCATION_SWEEP_SECONDS", "5.0")
            ),
            heartbeat_persist_seconds=float(
                source.get("CERTGUARD_HEARTBEAT_PERSIST_SECONDS", "30.0")
            ),
            max_ws_message_bytes=int(
                source.get("CERTGUARD_MAX_WS_MESSAGE_BYTES", "1048576")
            ),
        )


_AGENT_CA_PROCESS_LOCK = threading.Lock()


def _fsync_dir(directory: Path) -> None:
    fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_file_atomic(path: Path, data: bytes, mode: int) -> None:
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


def load_or_create_agent_ca(config: ControllerConfig, secret_box: SecretBox) -> AgentCA:
    """Load the encrypted AgentCA from disk, or generate and seal a new one."""
    cert_path = config.resolved_agent_ca_cert_path
    key_env_path = config.resolved_agent_ca_key_envelope_path
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_env_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = cert_path.parent / ".agent-ca.lock"

    with _AGENT_CA_PROCESS_LOCK:
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            cert_exists = cert_path.is_file()
            key_exists = key_env_path.is_file()

            if cert_exists != key_exists:
                raise RuntimeError(
                    "AgentCA state is incomplete: both cert and encrypted key envelope must exist"
                )

            if cert_exists and key_exists:
                cert_pem = cert_path.read_bytes()
                envelope = key_env_path.read_text(encoding="ascii").strip()
                key_pem = secret_box.decrypt(envelope, context=_AGENT_CA_CONTEXT)
                return AgentCA.from_pem(cert_pem, key_pem)

            agent_ca = AgentCA.generate()
            envelope = secret_box.encrypt(
                agent_ca.export_private_key_pem(),
                context=_AGENT_CA_CONTEXT,
            )
            _write_file_atomic(key_env_path, envelope.encode("ascii") + b"\n", 0o600)
            _write_file_atomic(cert_path, agent_ca.export_ca_cert_pem(), 0o644)
            return agent_ca
        finally:
            with suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)


def build_controller_ssl_context(
    *,
    tls_cert_path: Path,
    tls_key_path: Path,
    agent_ca_cert_pem: bytes,
) -> ssl.SSLContext:
    """Build a TLS server context accepting optional AgentCA-signed client certs."""
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ssl_ctx.load_cert_chain(str(tls_cert_path), str(tls_key_path))
    ssl_ctx.load_verify_locations(cadata=agent_ca_cert_pem.decode("ascii"))
    ssl_ctx.verify_mode = ssl.CERT_OPTIONAL
    return ssl_ctx
