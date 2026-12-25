from __future__ import annotations

import grp
import hashlib
import json
import os
import shutil
from collections.abc import Awaitable, Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from pydantic import TypeAdapter, ValidationError

from certguard.agent.adapters.base import ServiceAdapter
from certguard.agent.tls_probe import (
    TlsProbeError,
    TlsProbeResult,
    cert_matches_hostname,
)
from certguard.protocol.messages import (
    CsrDirective,
    CsrSubmitted,
    DeployDirective,
    DeploymentReported,
    KeyAlgorithm,
    SafePathSegment,
)

_SAFE_SEGMENT_ADAPTER: TypeAdapter[str] = TypeAdapter(SafePathSegment)
type _PrivateKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
type ProbeFn = Callable[
    [str, int, str, str, tuple[str, ...]],
    Awaitable[TlsProbeResult],
]


@dataclass(frozen=True, slots=True)
class AgentInstanceState:
    """Persisted per-instance deployment state in state.json."""

    instance_id: str
    active_revision: str | None = None
    previous_revision: str | None = None
    last_attempted_epoch: int = 0
    in_progress_epoch: int | None = None
    pending_report: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "instance_id": self.instance_id,
            "active_revision": self.active_revision,
            "previous_revision": self.previous_revision,
            "last_attempted_epoch": self.last_attempted_epoch,
            "in_progress_epoch": self.in_progress_epoch,
        }
        if self.pending_report is not None:
            payload["pending_report"] = self.pending_report
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any], expected_instance_id: str) -> AgentInstanceState:
        raw_id = data.get("instance_id", expected_instance_id)
        instance_id = _validate_segment(str(raw_id), "instance_id")
        if instance_id != expected_instance_id:
            raise ValueError(
                f"state.json instance_id {instance_id!r} does not match {expected_instance_id!r}"
            )
        active = data.get("active_revision")
        previous = data.get("previous_revision")
        last_epoch = data.get("last_attempted_epoch", 0)
        in_progress = data.get("in_progress_epoch")
        pending_report = data.get("pending_report")
        if active is not None:
            active = _validate_segment(str(active), "active_revision")
        if previous is not None:
            previous = _validate_segment(str(previous), "previous_revision")
        if isinstance(last_epoch, bool) or not isinstance(last_epoch, int) or last_epoch < 0:
            raise ValueError("last_attempted_epoch must be a non-negative integer")
        if in_progress is not None and (
            isinstance(in_progress, bool) or not isinstance(in_progress, int) or in_progress < 1
        ):
            raise ValueError("in_progress_epoch must be a positive integer or null")
        validated_pending: dict[str, Any] | None = None
        if pending_report is not None:
            if not isinstance(pending_report, dict):
                raise ValueError("pending_report must be a JSON object or null")
            parsed_report = DeploymentReported.model_validate(pending_report)
            validated_pending = parsed_report.model_dump(mode="json")
        return cls(
            instance_id=instance_id,
            active_revision=active,
            previous_revision=previous,
            last_attempted_epoch=last_epoch,
            in_progress_epoch=in_progress,
            pending_report=validated_pending,
        )


@dataclass(frozen=True, slots=True)
class ReleaseMetadata:
    """Immutable metadata written to releases/<revision>/metadata.json."""

    instance_id: str
    generation: int
    deployment_epoch: int
    revision: str
    leaf_fingerprint_sha256: str
    not_after: datetime
    adapter: str
    listen_address: str
    listen_port: int
    sni_hostname: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "instance_id": self.instance_id,
            "generation": self.generation,
            "deployment_epoch": self.deployment_epoch,
            "revision": self.revision,
            "leaf_fingerprint_sha256": self.leaf_fingerprint_sha256,
            "not_after": self.not_after.astimezone(UTC).isoformat(),
            "adapter": self.adapter,
            "listen_address": self.listen_address,
            "listen_port": self.listen_port,
            "sni_hostname": self.sni_hostname,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReleaseMetadata:
        not_after = datetime.fromisoformat(str(data["not_after"]))
        if not_after.tzinfo is None or not_after.utcoffset() is None:
            raise ValueError("metadata.json not_after must include timezone")
        return cls(
            instance_id=_validate_segment(str(data["instance_id"]), "instance_id"),
            generation=int(data["generation"]),
            deployment_epoch=int(data["deployment_epoch"]),
            revision=_validate_segment(str(data["revision"]), "revision"),
            leaf_fingerprint_sha256=str(data["leaf_fingerprint_sha256"]).lower(),
            not_after=not_after.astimezone(UTC),
            adapter=str(data["adapter"]),
            listen_address=str(data["listen_address"]),
            listen_port=int(data["listen_port"]),
            sni_hostname=str(data["sni_hostname"]),
        )


def _validate_segment(value: str, label: str) -> str:
    try:
        return _SAFE_SEGMENT_ADAPTER.validate_python(value)
    except ValidationError as exc:
        raise ValueError(f"invalid {label}: {value!r}") from exc


def _fsync_dir(directory: Path) -> None:
    fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write_bytes(
    path: Path,
    content: bytes,
    *,
    key_group: str | None = None,
    is_private_key: bool = False,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{uuid4().hex}.tmp"
    mode = (0o640 if key_group is not None else 0o600) if is_private_key else 0o644
    gid: int | None = None
    if is_private_key and key_group is not None:
        gid = grp.getgrnam(key_group).gr_gid

    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        if gid is not None:
            os.fchown(fd, -1, gid)
        os.fchmod(fd, mode)
        view = memoryview(content)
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


def _atomic_swap_symlink(link_path: Path, target: str) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_link = link_path.parent / f".{link_path.name}.{uuid4().hex}.tmp"
    try:
        os.symlink(target, tmp_link)
        os.replace(tmp_link, link_path)
    except BaseException:
        with suppress(OSError):
            tmp_link.unlink()
        raise
    _fsync_dir(link_path.parent)


def _generate_private_key(key_algorithm: KeyAlgorithm) -> _PrivateKey:
    if key_algorithm == "ecdsa-p256":
        return ec.generate_private_key(ec.SECP256R1())
    if key_algorithm == "rsa-2048":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    raise ValueError(f"unsupported key_algorithm: {key_algorithm!r}")


def _serialize_private_key(key: _PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _load_private_key(path: Path) -> _PrivateKey:
    raw = path.read_bytes()
    key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(key, (ec.EllipticCurvePrivateKey, rsa.RSAPrivateKey)):
        raise TypeError("private key must be ECDSA or RSA")
    return key


def _spki_sha256(key: _PrivateKey) -> str:
    spki_der = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki_der).hexdigest()


def _build_csr_pem(key: _PrivateKey, identifiers: Sequence[str]) -> str:
    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identifiers[0])]))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in identifiers]),
            critical=False,
        )
    )
    csr = builder.sign(key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _verify_leaf_matches_key_and_names(
    fullchain_pem: str,
    private_key: _PrivateKey,
    required_identifiers: Sequence[str],
    *,
    now: datetime | None = None,
) -> tuple[str, datetime]:
    cert = x509.load_pem_x509_certificate(fullchain_pem.encode("utf-8"))
    current = (now if now is not None else datetime.now(UTC)).astimezone(UTC)
    if not (cert.not_valid_before_utc <= current < cert.not_valid_after_utc):
        raise ValueError(
            "leaf certificate is outside its validity window "
            f"({cert.not_valid_before_utc.isoformat()} to {cert.not_valid_after_utc.isoformat()})"
        )
    cert_spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_spki = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if cert_spki != key_spki:
        raise ValueError("leaf certificate public key does not match private key")
    for name in dict.fromkeys(required_identifiers):
        if not cert_matches_hostname(cert, name):
            raise ValueError(f"leaf certificate does not cover identifier {name!r}")
    leaf_fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return leaf_fp, cert.not_valid_after_utc


def _read_current_revision(current_link: Path) -> str | None:
    if not current_link.is_symlink():
        return None
    target = os.readlink(current_link)
    parts = Path(target).parts
    if len(parts) == 2 and parts[0] == "releases":
        return _validate_segment(parts[1], "current revision")
    return None


class InstanceStore:
    """Manages on-disk certificate state, pending keys, releases, and recovery."""

    def __init__(self, root_dir: Path) -> None:
        self._root_dir = root_dir

    @property
    def root_dir(self) -> Path:
        return self._root_dir

    def instance_dir(self, instance_id: str) -> Path:
        safe_id = _validate_segment(instance_id, "instance_id")
        return self._root_dir / safe_id

    def _state_path(self, instance_id: str) -> Path:
        return self.instance_dir(instance_id) / "state.json"

    def _current_link(self, instance_id: str) -> Path:
        return self.instance_dir(instance_id) / "current"

    def _pending_dir(self, instance_id: str, generation: int) -> Path:
        if isinstance(generation, bool) or generation < 1:
            raise ValueError("generation must be >= 1")
        return self.instance_dir(instance_id) / "pending" / f"gen-{generation}"

    def _release_dir(self, instance_id: str, revision: str) -> Path:
        safe_rev = _validate_segment(revision, "revision")
        return self.instance_dir(instance_id) / "releases" / safe_rev

    def load_state(self, instance_id: str) -> AgentInstanceState:
        safe_id = _validate_segment(instance_id, "instance_id")
        state_path = self._state_path(safe_id)
        if not state_path.exists():
            return AgentInstanceState(instance_id=safe_id)
        raw = json.loads(state_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise TypeError("state.json must contain a JSON object")
        return AgentInstanceState.from_dict(raw, safe_id)

    def save_state(self, state: AgentInstanceState) -> None:
        payload = json.dumps(state.to_dict(), sort_keys=True, indent=2).encode("utf-8") + b"\n"
        _atomic_write_bytes(self._state_path(state.instance_id), payload)

    def list_in_progress_instances(self) -> tuple[str, ...]:
        if not self._root_dir.exists():
            return ()
        found: list[str] = []
        for entry in sorted(self._root_dir.iterdir()):
            if not entry.is_dir():
                continue
            state_file = entry / "state.json"
            if not state_file.is_file():
                continue
            try:
                state = self.load_state(entry.name)
            except (OSError, ValueError, TypeError):
                continue
            if state.in_progress_epoch is not None:
                found.append(state.instance_id)
        return tuple(found)

    def list_pending_reports(self) -> tuple[DeploymentReported, ...]:
        """Return durable unsent DeploymentReported entries persisted in state.json."""
        if not self._root_dir.exists():
            return ()
        reports: list[DeploymentReported] = []
        for entry in sorted(self._root_dir.iterdir()):
            if not entry.is_dir() or not (entry / "state.json").is_file():
                continue
            try:
                state = self.load_state(entry.name)
            except (OSError, ValueError, TypeError):
                continue
            if state.pending_report is None:
                continue
            reports.append(DeploymentReported.model_validate(state.pending_report))
        return tuple(reports)

    def clear_pending_report(self, instance_id: str, deployment_epoch: int) -> bool:
        """Clear pending_report only when its deployment_epoch matches."""
        safe_id = _validate_segment(instance_id, "instance_id")
        state = self.load_state(safe_id)
        if state.pending_report is None:
            return False
        if state.pending_report.get("deployment_epoch") != deployment_epoch:
            return False
        self.save_state(
            AgentInstanceState(
                instance_id=state.instance_id,
                active_revision=state.active_revision,
                previous_revision=state.previous_revision,
                last_attempted_epoch=state.last_attempted_epoch,
                in_progress_epoch=state.in_progress_epoch,
                pending_report=None,
            )
        )
        return True

    def _load_release_metadata(self, instance_id: str, revision: str) -> ReleaseMetadata:
        meta_path = self._release_dir(instance_id, revision) / "metadata.json"
        raw = json.loads(meta_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise TypeError("metadata.json must contain a JSON object")
        return ReleaseMetadata.from_dict(raw)

    def get_recovery_adapter(self, instance_id: str) -> str | None:
        """Return the adapter recorded for the candidate or active release, if readable."""
        safe_id = _validate_segment(instance_id, "instance_id")
        state = self.load_state(safe_id)
        candidates = (
            _read_current_revision(self._current_link(safe_id)),
            state.active_revision,
        )
        for rev in candidates:
            if rev is None:
                continue
            try:
                return self._load_release_metadata(safe_id, rev).adapter
            except (OSError, ValueError, TypeError, KeyError):
                continue
        return None

    def _cleanup_pending(self, instance_id: str, up_to_generation: int) -> None:
        pending_root = self.instance_dir(instance_id) / "pending"
        if not pending_root.exists():
            return
        removed = False
        for entry in pending_root.iterdir():
            if not entry.is_dir() or not entry.name.startswith("gen-"):
                continue
            suffix = entry.name[4:]
            if not suffix.isdigit():
                continue
            if int(suffix) <= up_to_generation:
                shutil.rmtree(entry)
                removed = True
        if removed:
            _fsync_dir(pending_root)

    def prepare_csr(
        self,
        instance_id: str,
        directive: CsrDirective,
        *,
        key_group: str | None = None,
    ) -> CsrSubmitted:
        safe_id = _validate_segment(instance_id, "instance_id")
        pending_dir = self._pending_dir(safe_id, directive.generation)
        key_path = pending_dir / "private.key"
        csr_meta_path = pending_dir / "csr.json"

        if csr_meta_path.is_file() and key_path.is_file():
            raw = json.loads(csr_meta_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return CsrSubmitted(
                    instance_id=safe_id,
                    generation=directive.generation,
                    csr_pem=str(raw["csr_pem"]),
                    public_key_spki_sha256=str(raw["public_key_spki_sha256"]),
                )

        if key_path.is_file():
            private_key = _load_private_key(key_path)
        elif not directive.rekey and (self._current_link(safe_id) / "private.key").is_file():
            private_key = _load_private_key(self._current_link(safe_id) / "private.key")
        else:
            private_key = _generate_private_key(directive.key_algorithm)
            _atomic_write_bytes(
                key_path,
                _serialize_private_key(private_key),
                key_group=key_group,
                is_private_key=True,
            )

        if not key_path.is_file():
            _atomic_write_bytes(
                key_path,
                _serialize_private_key(private_key),
                key_group=key_group,
                is_private_key=True,
            )

        csr_pem = _build_csr_pem(private_key, directive.identifiers)
        spki_sha256 = _spki_sha256(private_key)
        meta = {
            "generation": directive.generation,
            "identifiers": list(directive.identifiers),
            "key_algorithm": directive.key_algorithm,
            "rekey": directive.rekey,
            "public_key_spki_sha256": spki_sha256,
            "csr_pem": csr_pem,
        }
        _atomic_write_bytes(
            csr_meta_path,
            json.dumps(meta, sort_keys=True, indent=2).encode("utf-8") + b"\n",
        )
        return CsrSubmitted(
            instance_id=safe_id,
            generation=directive.generation,
            csr_pem=csr_pem,
            public_key_spki_sha256=spki_sha256,
        )

    def _load_key_and_identifiers(
        self,
        instance_id: str,
        directive: DeployDirective,
    ) -> tuple[_PrivateKey, tuple[str, ...]]:
        pending_dir = self._pending_dir(instance_id, directive.generation)
        pending_key = pending_dir / "private.key"
        pending_meta = pending_dir / "csr.json"
        if pending_key.is_file():
            key = _load_private_key(pending_key)
        else:
            current_key = self._current_link(instance_id) / "private.key"
            if not current_key.is_file():
                raise FileNotFoundError(
                    f"missing private key for generation {directive.generation}"
                )
            key = _load_private_key(current_key)

        identifiers: list[str] = [directive.sni_hostname]
        if pending_meta.is_file():
            raw = json.loads(pending_meta.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("identifiers"), list):
                identifiers.extend(str(item) for item in raw["identifiers"])
        return key, tuple(dict.fromkeys(identifiers))

    def _commit_candidate(
        self,
        state: AgentInstanceState,
        meta: ReleaseMetadata,
        *,
        epoch: int,
        logs: str,
    ) -> DeploymentReported:
        new_previous = (
            state.active_revision
            if state.active_revision != meta.revision
            else state.previous_revision
        )
        report = DeploymentReported(
            instance_id=state.instance_id,
            generation=meta.generation,
            deployment_epoch=epoch,
            outcome="verified",
            observed_revision=meta.revision,
            served_fingerprint_sha256=meta.leaf_fingerprint_sha256,
            cert_not_after=meta.not_after,
            logs=logs,
        )
        next_state = AgentInstanceState(
            instance_id=state.instance_id,
            active_revision=meta.revision,
            previous_revision=new_previous,
            last_attempted_epoch=epoch,
            in_progress_epoch=None,
            pending_report=report.model_dump(mode="json"),
        )
        self.save_state(next_state)
        self._cleanup_pending(state.instance_id, meta.generation)
        return report

    async def _rollback_to_previous(
        self,
        state: AgentInstanceState,
        *,
        generation: int,
        epoch: int,
        adapter: ServiceAdapter,
        probe_fn: ProbeFn,
        reason: str,
    ) -> DeploymentReported:
        logs = [reason] if reason else []
        current_link = self._current_link(state.instance_id)
        observed_rev: str | None = state.active_revision
        observed_fp: str | None = None
        observed_not_after: datetime | None = None

        if state.active_revision is None:
            if current_link.is_symlink() or current_link.exists():
                current_link.unlink()
                _fsync_dir(current_link.parent)
            logs.append("no previous revision available to restore")
        else:
            _atomic_swap_symlink(current_link, f"releases/{state.active_revision}")
            reload_res = await adapter.reload()
            reload_logs = reload_res.format_logs()
            if reload_logs:
                logs.append(f"rollback reload: {reload_logs}")
            if not reload_res.ok:
                logs.append("rollback reload failed")
            try:
                prev_meta = self._load_release_metadata(
                    state.instance_id,
                    state.active_revision,
                )
                probe_res = await probe_fn(
                    prev_meta.listen_address,
                    prev_meta.listen_port,
                    prev_meta.sni_hostname,
                    prev_meta.leaf_fingerprint_sha256,
                    (prev_meta.sni_hostname,),
                )
                observed_fp = probe_res.leaf_fingerprint_sha256
                observed_not_after = probe_res.not_after
            except (OSError, ValueError, TypeError, KeyError, TlsProbeError) as exc:
                logs.append(f"rollback probe failed: {exc}")

        report = DeploymentReported(
            instance_id=state.instance_id,
            generation=generation,
            deployment_epoch=epoch,
            outcome="rolled_back",
            observed_revision=observed_rev,
            served_fingerprint_sha256=observed_fp,
            cert_not_after=observed_not_after,
            logs="\n".join(logs),
        )
        next_state = AgentInstanceState(
            instance_id=state.instance_id,
            active_revision=state.active_revision,
            previous_revision=state.previous_revision,
            last_attempted_epoch=epoch,
            in_progress_epoch=None,
            pending_report=report.model_dump(mode="json"),
        )
        self.save_state(next_state)
        return report

    async def apply_deploy(
        self,
        instance_id: str,
        directive: DeployDirective,
        adapter: ServiceAdapter,
        probe_fn: ProbeFn,
    ) -> DeploymentReported:
        safe_id = _validate_segment(instance_id, "instance_id")
        state = self.load_state(safe_id)

        if directive.deployment_epoch <= state.last_attempted_epoch:
            return DeploymentReported(
                instance_id=safe_id,
                generation=directive.generation,
                deployment_epoch=directive.deployment_epoch,
                outcome="skipped_stale",
                observed_revision=state.active_revision,
                logs=(
                    f"epoch {directive.deployment_epoch} <= last_attempted_epoch "
                    f"{state.last_attempted_epoch}"
                ),
            )

        try:
            private_key, required_identifiers = self._load_key_and_identifiers(
                safe_id,
                directive,
            )
            leaf_fp, not_after = _verify_leaf_matches_key_and_names(
                directive.fullchain_pem,
                private_key,
                required_identifiers,
            )
        except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as exc:
            report = DeploymentReported(
                instance_id=safe_id,
                generation=directive.generation,
                deployment_epoch=directive.deployment_epoch,
                outcome="rejected_validation",
                observed_revision=state.active_revision,
                logs=str(exc),
            )
            self.save_state(
                AgentInstanceState(
                    instance_id=safe_id,
                    active_revision=state.active_revision,
                    previous_revision=state.previous_revision,
                    last_attempted_epoch=directive.deployment_epoch,
                    in_progress_epoch=None,
                    pending_report=report.model_dump(mode="json"),
                )
            )
            return report

        release_dir = self._release_dir(safe_id, directive.revision)
        meta = ReleaseMetadata(
            instance_id=safe_id,
            generation=directive.generation,
            deployment_epoch=directive.deployment_epoch,
            revision=directive.revision,
            leaf_fingerprint_sha256=leaf_fp,
            not_after=not_after,
            adapter=directive.adapter,
            listen_address=directive.listen_address,
            listen_port=directive.listen_port,
            sni_hostname=directive.sni_hostname,
        )
        try:
            if directive.revision != state.active_revision:
                release_dir.mkdir(parents=True, exist_ok=True)
                _atomic_write_bytes(
                    release_dir / "private.key",
                    _serialize_private_key(private_key),
                    key_group=adapter.key_group,
                    is_private_key=True,
                )
                _atomic_write_bytes(
                    release_dir / "fullchain.crt",
                    directive.fullchain_pem.encode("utf-8"),
                )
                _atomic_write_bytes(
                    release_dir / "metadata.json",
                    json.dumps(meta.to_dict(), sort_keys=True, indent=2).encode("utf-8") + b"\n",
                )
                _fsync_dir(release_dir)
                _fsync_dir(release_dir.parent)
            elif not (
                (release_dir / "private.key").is_file()
                and (release_dir / "fullchain.crt").is_file()
                and (release_dir / "metadata.json").is_file()
            ):
                raise FileNotFoundError(
                    f"active release directory {release_dir} is missing required files"
                )
        except (KeyError, OSError) as exc:
            if directive.revision != state.active_revision:
                with suppress(OSError):
                    shutil.rmtree(release_dir)
            report = DeploymentReported(
                instance_id=safe_id,
                generation=directive.generation,
                deployment_epoch=directive.deployment_epoch,
                outcome="rejected_validation",
                observed_revision=state.active_revision,
                logs=f"failed to stage release: {exc}",
            )
            self.save_state(
                AgentInstanceState(
                    instance_id=safe_id,
                    active_revision=state.active_revision,
                    previous_revision=state.previous_revision,
                    last_attempted_epoch=directive.deployment_epoch,
                    in_progress_epoch=None,
                    pending_report=report.model_dump(mode="json"),
                )
            )
            return report

        validate_res = await adapter.validate()
        if not validate_res.ok:
            if directive.revision != state.active_revision:
                shutil.rmtree(release_dir)
                _fsync_dir(release_dir.parent)
            report = DeploymentReported(
                instance_id=safe_id,
                generation=directive.generation,
                deployment_epoch=directive.deployment_epoch,
                outcome="rejected_validation",
                observed_revision=state.active_revision,
                logs=validate_res.format_logs() or "adapter validate failed",
            )
            self.save_state(
                AgentInstanceState(
                    instance_id=safe_id,
                    active_revision=state.active_revision,
                    previous_revision=state.previous_revision,
                    last_attempted_epoch=directive.deployment_epoch,
                    in_progress_epoch=None,
                    pending_report=report.model_dump(mode="json"),
                )
            )
            return report

        in_progress_state = AgentInstanceState(
            instance_id=safe_id,
            active_revision=state.active_revision,
            previous_revision=state.previous_revision,
            last_attempted_epoch=state.last_attempted_epoch,
            in_progress_epoch=directive.deployment_epoch,
        )
        self.save_state(in_progress_state)
        _atomic_swap_symlink(
            self._current_link(safe_id),
            f"releases/{directive.revision}",
        )

        reload_res = await adapter.reload()
        if not reload_res.ok:
            return await self._rollback_to_previous(
                in_progress_state,
                generation=directive.generation,
                epoch=directive.deployment_epoch,
                adapter=adapter,
                probe_fn=probe_fn,
                reason=reload_res.format_logs() or "adapter reload failed",
            )

        try:
            await probe_fn(
                directive.listen_address,
                directive.listen_port,
                directive.sni_hostname,
                leaf_fp,
                required_identifiers,
            )
        except TlsProbeError as exc:
            logs = "\n".join(part for part in (reload_res.format_logs(), str(exc)) if part)
            return await self._rollback_to_previous(
                in_progress_state,
                generation=directive.generation,
                epoch=directive.deployment_epoch,
                adapter=adapter,
                probe_fn=probe_fn,
                reason=logs,
            )

        return self._commit_candidate(
            in_progress_state,
            meta,
            epoch=directive.deployment_epoch,
            logs=reload_res.format_logs(),
        )

    async def recover_in_progress(
        self,
        instance_id: str,
        adapter: ServiceAdapter,
        probe_fn: ProbeFn,
    ) -> DeploymentReported | None:
        safe_id = _validate_segment(instance_id, "instance_id")
        state = self.load_state(safe_id)
        if state.in_progress_epoch is None:
            return None
        epoch = state.in_progress_epoch
        candidate_rev = _read_current_revision(self._current_link(safe_id))

        if candidate_rev is None or candidate_rev == state.active_revision:
            return await self._rollback_to_previous(
                state,
                generation=1,
                epoch=epoch,
                adapter=adapter,
                probe_fn=probe_fn,
                reason="recovered from crash before symlink swap",
            )

        try:
            meta = self._load_release_metadata(safe_id, candidate_rev)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            return await self._rollback_to_previous(
                state,
                generation=1,
                epoch=epoch,
                adapter=adapter,
                probe_fn=probe_fn,
                reason=f"failed to load candidate release metadata on recovery: {exc}",
            )

        required_ids: list[str] = [meta.sni_hostname]
        pending_meta = self._pending_dir(safe_id, meta.generation) / "csr.json"
        if pending_meta.is_file():
            try:
                raw = json.loads(pending_meta.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("identifiers"), list):
                    required_ids.extend(str(item) for item in raw["identifiers"])
            except (OSError, ValueError, TypeError):
                pass

        try:
            await probe_fn(
                meta.listen_address,
                meta.listen_port,
                meta.sni_hostname,
                meta.leaf_fingerprint_sha256,
                tuple(dict.fromkeys(required_ids)),
            )
        except TlsProbeError as exc:
            return await self._rollback_to_previous(
                state,
                generation=meta.generation,
                epoch=epoch,
                adapter=adapter,
                probe_fn=probe_fn,
                reason=f"recovery probe failed: {exc}",
            )

        return self._commit_candidate(
            state,
            meta,
            epoch=epoch,
            logs="recovered in_progress_epoch after verified TLS probe",
        )
