from __future__ import annotations

import fcntl
import ipaddress
import json
import logging
import math
import os
import ssl
import threading
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from certguard.controller.acme.provider import generate_account_key_pem
from certguard.controller.crypto import AgentCA, SecretBox

_AGENT_CA_CONTEXT = b"certguard:agent-ca:key"
_ACME_ACCOUNT_CONTEXT = b"certguard:acme-account:key"
logger = logging.getLogger(__name__)
_TRUE_BOOL_VALUES = frozenset({"1", "true", "yes"})
_FALSE_BOOL_VALUES = frozenset({"0", "false", "no"})


def _parse_bool_env(name: str, raw: str | None, *, default: bool = False) -> bool:
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if not normalized:
        return default
    if normalized in _TRUE_BOOL_VALUES:
        return True
    if normalized in _FALSE_BOOL_VALUES:
        return False
    raise ValueError(f"{name} must be one of 1/0, true/false, yes/no")


def is_loopback_host(host: str) -> bool:
    """Return True only if host is localhost or a loopback IP address."""
    candidate = host.strip()
    if not candidate:
        return False
    if candidate.lower() == "localhost":
        return True
    if "%" in candidate:
        return False
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def validate_startup_auth_policy(config: ControllerConfig) -> None:
    """Fail closed when binding an unauthenticated dashboard to a non-loopback host."""
    if config.admin_token is not None:
        return
    if config.allow_unauthenticated_dashboard:
        logger.warning(
            "CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD is enabled on host %s",
            config.host,
        )
        return
    if is_loopback_host(config.host):
        return
    raise ValueError(
        f"Refusing to bind unauthenticated dashboard to non-loopback host {config.host!r}; "
        "set CERTGUARD_ADMIN_TOKEN (recommended) or "
        "CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD=1 if protected by an authenticated "
        "reverse proxy"
    )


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
    acme_account_key_envelope_path: Path | None = None
    acme_account_metadata_path: Path | None = None
    acme_contact_emails: tuple[str, ...] = ()
    acme_tos_agreed: bool = False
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
    admin_token: str | None = None
    allow_unauthenticated_dashboard: bool = False
    session_ttl_seconds: int = 43200

    def __post_init__(self) -> None:
        if isinstance(self.port, bool) or not (1 <= self.port <= 65535):
            raise ValueError("port must be between 1 and 65535")
        if isinstance(self.join_token_ttl_seconds, bool) or self.join_token_ttl_seconds < 1:
            raise ValueError("join_token_ttl_seconds must be >= 1")
        if isinstance(self.agent_cert_validity_days, bool) or self.agent_cert_validity_days < 1:
            raise ValueError("agent_cert_validity_days must be >= 1")
        if isinstance(self.max_ws_message_bytes, bool) or self.max_ws_message_bytes < 1:
            raise ValueError("max_ws_message_bytes must be >= 1")
        if self.admin_token is not None:
            if not self.admin_token:
                raise ValueError("admin_token must not be empty")
            if any(ch.isspace() for ch in self.admin_token):
                raise ValueError("admin_token must not contain whitespace")
            if len(self.admin_token) < 16:
                raise ValueError("admin_token must be at least 16 characters")
        if isinstance(self.session_ttl_seconds, bool) or not (
            60 <= self.session_ttl_seconds <= 604800
        ):
            raise ValueError("session_ttl_seconds must be between 60 and 604800")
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
        if self.acme_directory_url is not None:
            url = self.acme_directory_url
            if (
                not isinstance(url, str)
                or not url
                or url != url.strip()
                or any(ch.isspace() for ch in url)
            ):
                raise ValueError(
                    "acme_directory_url must be a non-empty http:// or https:// URL without whitespace"
                )
            parts = urlsplit(url)
            if parts.scheme not in {"http", "https"} or not parts.netloc:
                raise ValueError("acme_directory_url must be an http:// or https:// URL")
        for email in self.acme_contact_emails:
            if not isinstance(email, str) or not email or any(ch.isspace() for ch in email):
                raise ValueError(
                    "acme_contact_emails entries must be non-empty strings without whitespace"
                )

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

    @property
    def resolved_acme_account_key_envelope_path(self) -> Path:
        return (
            self.acme_account_key_envelope_path
            if self.acme_account_key_envelope_path is not None
            else self.data_dir / "acme-account.key.enc"
        )

    @property
    def resolved_acme_account_metadata_path(self) -> Path:
        return (
            self.acme_account_metadata_path
            if self.acme_account_metadata_path is not None
            else self.data_dir / "acme-account.json"
        )

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ControllerConfig:
        source = os.environ if env is None else env
        data_dir = Path(source.get("CERTGUARD_DATA_DIR", "/data"))

        def _opt_path(name: str) -> Path | None:
            raw = source.get(name)
            return Path(raw) if raw else None

        raw_contacts = source.get("CERTGUARD_ACME_CONTACT_EMAILS", "")
        contact_emails = tuple(
            entry.strip() for entry in raw_contacts.split(",") if entry.strip()
        )
        raw_admin_token = source.get("CERTGUARD_ADMIN_TOKEN")
        admin_token = None if raw_admin_token is None or raw_admin_token == "" else raw_admin_token

        return cls(
            database_url=source.get("DATABASE_URL", "sqlite+aiosqlite:////data/app.db"),
            data_dir=data_dir,
            host=source.get("CERTGUARD_HOST", "0.0.0.0"),
            port=int(source.get("CERTGUARD_PORT", "8443")),
            acme_directory_url=source.get("CERTGUARD_ACME_DIRECTORY_URL") or None,
            ca_domain=source.get("CERTGUARD_CA_DOMAIN", "letsencrypt.org"),
            acme_ssl_ca_path=_opt_path("CERTGUARD_ACME_SSL_CA_PATH"),
            acme_account_key_envelope_path=_opt_path(
                "CERTGUARD_ACME_ACCOUNT_KEY_ENVELOPE_PATH"
            ),
            acme_account_metadata_path=_opt_path("CERTGUARD_ACME_ACCOUNT_METADATA_PATH"),
            acme_contact_emails=contact_emails,
            acme_tos_agreed=_parse_bool_env(
                "CERTGUARD_ACME_TOS_AGREED",
                source.get("CERTGUARD_ACME_TOS_AGREED"),
                default=False,
            ),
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
            admin_token=admin_token,
            allow_unauthenticated_dashboard=_parse_bool_env(
                "CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD",
                source.get("CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD"),
                default=False,
            ),
            session_ttl_seconds=int(
                source.get("CERTGUARD_SESSION_TTL_SECONDS", "43200")
            ),
        )


_AGENT_CA_PROCESS_LOCK = threading.Lock()
_ACME_ACCOUNT_PROCESS_LOCK = threading.Lock()


@dataclass(frozen=True, slots=True)
class PersistedAcmeAccount:
    """Decrypted ACME account key and optional cached account registration URL."""

    account_key_pem: bytes
    account_url: str | None
    directory_url: str


def build_acme_ssl_context(config: ControllerConfig) -> ssl.SSLContext | None:
    """Build an optional TLS client context trusting config.acme_ssl_ca_path."""
    ca_path = config.acme_ssl_ca_path
    if ca_path is None:
        return None
    if not ca_path.is_file():
        raise ValueError(f"ACME SSL CA bundle not found: {ca_path}")
    try:
        return ssl.create_default_context(cafile=str(ca_path))
    except (OSError, ssl.SSLError) as exc:
        raise ValueError(f"failed to load ACME SSL CA bundle {ca_path}: {exc}") from exc


def _validate_p256_private_key_pem(key_pem: bytes) -> None:
    try:
        key = serialization.load_pem_private_key(key_pem, password=None)
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise ValueError("ACME account key must be an unencrypted valid PEM private key") from exc
    is_p256 = isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(
        key.curve, ec.SECP256R1
    )
    if not is_p256:
        raise ValueError("ACME account key must be an ECDSA P-256 (secp256r1) private key")


def load_or_create_acme_account(
    config: ControllerConfig,
    secret_box: SecretBox,
) -> PersistedAcmeAccount:
    """Load the encrypted ACME account key and cached URL, or create a new P-256 key."""
    if config.acme_directory_url is None:
        raise ValueError("acme_directory_url is required to load or create an ACME account")

    envelope_path = config.resolved_acme_account_key_envelope_path
    metadata_path = config.resolved_acme_account_metadata_path
    envelope_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = envelope_path.parent / ".acme-account.lock"

    with _ACME_ACCOUNT_PROCESS_LOCK:
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            if envelope_path.is_file():
                envelope = envelope_path.read_text(encoding="ascii").strip()
                key_pem = secret_box.decrypt(envelope, context=_ACME_ACCOUNT_CONTEXT)
                _validate_p256_private_key_pem(key_pem)
            else:
                key_pem = generate_account_key_pem()
                envelope = secret_box.encrypt(key_pem, context=_ACME_ACCOUNT_CONTEXT)
                _write_file_atomic(envelope_path, envelope.encode("ascii") + b"\n", 0o600)

            account_url: str | None = None
            if metadata_path.is_file():
                try:
                    raw_meta = json.loads(metadata_path.read_text(encoding="utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise RuntimeError("corrupt ACME account metadata") from exc
                if not isinstance(raw_meta, dict):
                    raise RuntimeError("corrupt ACME account metadata")
                meta_dir = raw_meta.get("directory_url")
                meta_url = raw_meta.get("account_url")
                if (
                    not isinstance(meta_dir, str)
                    or not meta_dir.strip()
                    or not isinstance(meta_url, str)
                    or not meta_url.strip()
                ):
                    raise RuntimeError("corrupt ACME account metadata")
                if meta_dir == config.acme_directory_url:
                    account_url = meta_url

            return PersistedAcmeAccount(
                account_key_pem=key_pem,
                account_url=account_url,
                directory_url=config.acme_directory_url,
            )
        finally:
            with suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)


def save_acme_account_metadata(
    config: ControllerConfig,
    *,
    directory_url: str,
    account_url: str,
) -> None:
    """Persist ACME account registration metadata atomically."""
    envelope_path = config.resolved_acme_account_key_envelope_path
    metadata_path = config.resolved_acme_account_metadata_path
    envelope_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = envelope_path.parent / ".acme-account.lock"
    payload = (
        json.dumps(
            {"directory_url": directory_url, "account_url": account_url},
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        + b"\n"
    )

    with _ACME_ACCOUNT_PROCESS_LOCK:
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            _write_file_atomic(metadata_path, payload, 0o644)
        finally:
            with suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)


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
