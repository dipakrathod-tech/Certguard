from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable
from datetime import datetime
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from certguard.controller.acme.ratelimit import normalize_identifiers
from certguard.controller.db.models import (
    Agent,
    AuditLog,
    CertificatePolicy,
    CertificateRequest,
    IssuedCert,
    Order,
    ServerCertificateInstance,
    utc_now,
)
from certguard.controller.db.store import Store
from certguard.controller.notify import FailureAlertCallback
from certguard.protocol.messages import (
    CsrDirective,
    CsrSubmitted,
    DeployDirective,
    DeploymentReported,
    DesiredAgentState,
    InstanceDesiredState,
    KeyAlgorithm,
)

_AUDIT_ACTOR_PREFIX = "agent:"
_MIN_RSA_BITS = 2048


def _audit(
    *,
    actor: str,
    entity_type: str,
    entity_id: str,
    event_type: str,
    detail: dict[str, object],
    now: datetime,
) -> AuditLog:
    return AuditLog(
        id=uuid4().hex,
        actor=actor,
        entity_type=entity_type,
        entity_id=entity_id,
        event_type=event_type,
        detail_json=detail,
        created_at=now,
    )


def _derive_revision(generation: int, leaf_fingerprint_sha256: str) -> str:
    return f"gen-{generation}-{leaf_fingerprint_sha256[:12].lower()}"


def _validate_csr_against_policy(
    msg: CsrSubmitted,
    policy: CertificatePolicy,
) -> str | None:
    try:
        csr = x509.load_pem_x509_csr(msg.csr_pem.encode("ascii"))
    except (TypeError, ValueError, UnicodeEncodeError, UnsupportedAlgorithm):
        return "malformed CSR PEM"

    try:
        sig_valid = csr.is_signature_valid
    except (ValueError, UnsupportedAlgorithm):
        sig_valid = False
    if not sig_valid:
        return "CSR signature is invalid"

    try:
        pub = csr.public_key()
    except (ValueError, UnsupportedAlgorithm):
        return "CSR has an unsupported public key"

    if policy.key_algorithm == "ecdsa-p256":
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(
            pub.curve, ec.SECP256R1
        ):
            return "CSR public key does not match policy key_algorithm ecdsa-p256"
    elif policy.key_algorithm == "rsa-2048":
        if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < _MIN_RSA_BITS:
            return "CSR public key does not match policy key_algorithm rsa-2048"
    else:
        return f"unsupported policy key_algorithm: {policy.key_algorithm}"

    spki_der = pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    actual_spki = hashlib.sha256(spki_der).hexdigest()
    if actual_spki != msg.public_key_spki_sha256:
        return "CSR public_key_spki_sha256 does not match CSR payload"

    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return "CSR is missing SubjectAlternativeName extension"
    except x509.DuplicateExtension:
        return "CSR contains duplicate SubjectAlternativeName extension"

    if any(not isinstance(entry, x509.DNSName) for entry in san):
        return "CSR SAN contains unsupported non-DNS entries"
    csr_dns = san.get_values_for_type(x509.DNSName)

    if not csr_dns:
        return "CSR SAN contains no DNS names"

    if normalize_identifiers(csr_dns) != normalize_identifiers(policy.identifiers):
        return "CSR DNS SANs do not match policy identifiers"

    return None


async def _compute_desired_state_in_session(
    session: AsyncSession,
    agent_id: str,
) -> DesiredAgentState:
    instances = list(
        (
            await session.execute(
                select(ServerCertificateInstance)
                .where(ServerCertificateInstance.agent_id == agent_id)
                .order_by(ServerCertificateInstance.id.asc())
            )
        )
        .scalars()
        .all()
    )
    if not instances:
        return DesiredAgentState(instances=())

    instance_ids = [inst.id for inst in instances]
    policy_ids = list({inst.policy_id for inst in instances})

    policies = {
        pol.id: pol
        for pol in (
            await session.execute(
                select(CertificatePolicy).where(CertificatePolicy.id.in_(policy_ids))
            )
        )
        .scalars()
        .all()
    }

    request_keys = {
        (row[0], row[1])
        for row in (
            await session.execute(
                select(
                    CertificateRequest.instance_id,
                    CertificateRequest.generation,
                ).where(CertificateRequest.instance_id.in_(instance_ids))
            )
        ).all()
    }

    latest_certs: dict[str, tuple[IssuedCert, int]] = {}
    cert_rows = (
        await session.execute(
            select(IssuedCert, CertificateRequest.generation)
            .join(Order, IssuedCert.order_id == Order.id)
            .join(
                CertificateRequest,
                Order.request_id == CertificateRequest.id,
            )
            .where(IssuedCert.instance_id.in_(instance_ids))
            .order_by(
                CertificateRequest.generation.desc(),
                IssuedCert.created_at.desc(),
                IssuedCert.id.desc(),
            )
        )
    ).all()
    for cert, req_gen in cert_rows:
        if cert.instance_id not in latest_certs:
            latest_certs[cert.instance_id] = (cert, int(req_gen))

    desired_instances: list[InstanceDesiredState] = []
    for inst in instances:
        policy = policies.get(inst.policy_id)
        if policy is None:
            continue

        csr_directive: CsrDirective | None = None
        if (inst.id, inst.desired_generation) not in request_keys:
            key_algo: KeyAlgorithm = (
                "rsa-2048" if policy.key_algorithm == "rsa-2048" else "ecdsa-p256"
            )
            csr_directive = CsrDirective(
                generation=inst.desired_generation,
                identifiers=tuple(policy.identifiers),
                key_algorithm=key_algo,
                rekey=policy.rekey,
            )

        deploy_directive: DeployDirective | None = None
        latest_entry = latest_certs.get(inst.id)
        if latest_entry is not None and inst.deployment_epoch >= 1:
            cert, issued_gen = latest_entry
            needs_deploy = inst.deployment_epoch > inst.last_attempted_epoch
            if needs_deploy:
                deploy_directive = DeployDirective(
                    generation=issued_gen,
                    deployment_epoch=inst.deployment_epoch,
                    revision=_derive_revision(issued_gen, cert.leaf_fingerprint_sha256),
                    fullchain_pem=cert.fullchain_pem,
                    adapter=inst.adapter,
                    listen_address=inst.listen_address,
                    listen_port=inst.listen_port,
                    sni_hostname=inst.sni_hostname,
                )

        if csr_directive is not None or deploy_directive is not None:
            desired_instances.append(
                InstanceDesiredState(
                    instance_id=inst.id,
                    csr=csr_directive,
                    deploy=deploy_directive,
                )
            )

    return DesiredAgentState(
        instances=tuple(desired_instances),
    )


async def compute_desired_state(store: Store, agent_id: str) -> DesiredAgentState:
    """Project DesiredAgentState for agent_id using batched read queries."""
    async with store.read() as session:
        agent = await session.get(Agent, agent_id)
        if agent is None or agent.revoked_at is not None:
            return DesiredAgentState(instances=())
        return await _compute_desired_state_in_session(session, agent_id)


async def read_active_desired_state(
    store: Store,
    agent_id: str,
    expected_fingerprint: str,
) -> DesiredAgentState | None:
    """Return DesiredAgentState in one read transaction if agent matches active fingerprint."""
    async with store.read() as session:
        agent = await session.get(Agent, agent_id)
        if (
            agent is None
            or agent.revoked_at is not None
            or agent.mtls_fingerprint != expected_fingerprint
        ):
            return None
        return await _compute_desired_state_in_session(session, agent_id)


async def handle_csr_submitted(
    store: Store,
    agent_id: str,
    msg: CsrSubmitted,
    *,
    on_accepted: Callable[[], Awaitable[None]] | None = None,
    now: datetime | None = None,
) -> bool:
    """Validate and persist a session-bound CSR; wake issuance outside Store.write()."""
    ts = now if now is not None else utc_now()
    actor = f"{_AUDIT_ACTOR_PREFIX}{agent_id}"
    accepted = False

    async with store.write() as session:
        agent = await session.get(Agent, agent_id)
        if agent is None or agent.revoked_at is not None:
            session.add(
                _audit(
                    actor=actor,
                    entity_type="server_certificate_instance",
                    entity_id=msg.instance_id,
                    event_type="csr_rejected_unauthorized",
                    detail={
                        "generation": msg.generation,
                        "reason": "submitting agent is unknown or revoked",
                    },
                    now=ts,
                )
            )
            return False

        instance = await session.get(ServerCertificateInstance, msg.instance_id)
        if instance is None or instance.agent_id != agent_id:
            session.add(
                _audit(
                    actor=actor,
                    entity_type="server_certificate_instance",
                    entity_id=msg.instance_id,
                    event_type="csr_rejected_unauthorized",
                    detail={
                        "generation": msg.generation,
                        "reason": "instance not owned by submitting agent",
                    },
                    now=ts,
                )
            )
            return False

        policy = await session.get(CertificatePolicy, instance.policy_id)
        if policy is None:
            return False

        if msg.generation != instance.desired_generation:
            session.add(
                _audit(
                    actor=actor,
                    entity_type="server_certificate_instance",
                    entity_id=instance.id,
                    event_type="csr_ignored_stale_generation",
                    detail={
                        "submitted_generation": msg.generation,
                        "desired_generation": instance.desired_generation,
                    },
                    now=ts,
                )
            )
            return False

        existing = (
            await session.execute(
                select(CertificateRequest)
                .where(
                    CertificateRequest.instance_id == instance.id,
                    CertificateRequest.generation == msg.generation,
                )
                .order_by(CertificateRequest.created_at.desc(), CertificateRequest.id.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is not None:
            if existing.public_key_spki_sha256 == msg.public_key_spki_sha256:
                return False
            session.add(
                _audit(
                    actor=actor,
                    entity_type="server_certificate_instance",
                    entity_id=instance.id,
                    event_type="csr_rejected_conflict",
                    detail={
                        "generation": msg.generation,
                        "existing_spki": existing.public_key_spki_sha256,
                        "submitted_spki": msg.public_key_spki_sha256,
                    },
                    now=ts,
                )
            )
            return False

        error = _validate_csr_against_policy(msg, policy)
        if error is None and policy.rekey:
            reused = (
                await session.execute(
                    select(CertificateRequest.id)
                    .where(
                        CertificateRequest.instance_id == instance.id,
                        CertificateRequest.generation < msg.generation,
                        CertificateRequest.public_key_spki_sha256 == msg.public_key_spki_sha256,
                    )
                    .limit(1)
                )
            ).scalar_one_or_none()
            if reused is not None:
                error = "policy requires rekey; public key was already used in a previous generation"
        if error is not None:
            session.add(
                _audit(
                    actor=actor,
                    entity_type="server_certificate_instance",
                    entity_id=instance.id,
                    event_type="csr_rejected_invalid",
                    detail={
                        "generation": msg.generation,
                        "reason": error,
                    },
                    now=ts,
                )
            )
            return False

        request_id = uuid4().hex
        session.add(
            CertificateRequest(
                id=request_id,
                instance_id=instance.id,
                generation=msg.generation,
                csr_pem=msg.csr_pem,
                public_key_spki_sha256=msg.public_key_spki_sha256,
                submitted_by_agent_id=agent_id,
                created_at=ts,
            )
        )
        session.add(
            _audit(
                actor=actor,
                entity_type="server_certificate_instance",
                entity_id=instance.id,
                event_type="csr_accepted",
                detail={
                    "request_id": request_id,
                    "generation": msg.generation,
                    "public_key_spki_sha256": msg.public_key_spki_sha256,
                },
                now=ts,
            )
        )
        accepted = True

    if accepted and on_accepted is not None:
        await on_accepted()
    return accepted


async def handle_deployment_reported(
    store: Store,
    agent_id: str,
    msg: DeploymentReported,
    *,
    on_failure: FailureAlertCallback | None = None,
    now: datetime | None = None,
) -> bool:
    """Apply a fresh DeploymentReported outcome and fence out stale epochs."""
    ts = now if now is not None else utc_now()
    actor = f"{_AUDIT_ACTOR_PREFIX}{agent_id}"
    failure_alert: tuple[str, str, dict[str, object]] | None = None

    async with store.write() as session:
        agent = await session.get(Agent, agent_id)
        if agent is None or agent.revoked_at is not None:
            session.add(
                _audit(
                    actor=actor,
                    entity_type="server_certificate_instance",
                    entity_id=msg.instance_id,
                    event_type="deployment_report_rejected_unauthorized",
                    detail={
                        "deployment_epoch": msg.deployment_epoch,
                        "outcome": msg.outcome,
                        "reason": "submitting agent is unknown or revoked",
                    },
                    now=ts,
                )
            )
            return False

        instance = await session.get(ServerCertificateInstance, msg.instance_id)
        if instance is None or instance.agent_id != agent_id:
            session.add(
                _audit(
                    actor=actor,
                    entity_type="server_certificate_instance",
                    entity_id=msg.instance_id,
                    event_type="deployment_report_rejected_unauthorized",
                    detail={
                        "deployment_epoch": msg.deployment_epoch,
                        "outcome": msg.outcome,
                    },
                    now=ts,
                )
            )
            return False

        if msg.deployment_epoch <= instance.last_attempted_epoch:
            session.add(
                _audit(
                    actor=actor,
                    entity_type="server_certificate_instance",
                    entity_id=instance.id,
                    event_type="deployment_report_stale_ignored",
                    detail={
                        "deployment_epoch": msg.deployment_epoch,
                        "last_attempted_epoch": instance.last_attempted_epoch,
                        "outcome": msg.outcome,
                        "logs": msg.logs,
                    },
                    now=ts,
                )
            )
            return False

        if msg.deployment_epoch > instance.deployment_epoch:
            session.add(
                _audit(
                    actor=actor,
                    entity_type="server_certificate_instance",
                    entity_id=instance.id,
                    event_type="deployment_report_rejected_future_epoch",
                    detail={
                        "deployment_epoch": msg.deployment_epoch,
                        "controller_deployment_epoch": instance.deployment_epoch,
                        "outcome": msg.outcome,
                    },
                    now=ts,
                )
            )
            return False

        if msg.outcome == "skipped_stale":
            session.add(
                _audit(
                    actor=actor,
                    entity_type="server_certificate_instance",
                    entity_id=instance.id,
                    event_type="deployment_skipped_stale",
                    detail={
                        "deployment_epoch": msg.deployment_epoch,
                        "generation": msg.generation,
                        "logs": msg.logs,
                    },
                    now=ts,
                )
            )
            return False

        if msg.outcome == "verified":
            matched_cert = (
                await session.execute(
                    select(IssuedCert)
                    .join(Order, IssuedCert.order_id == Order.id)
                    .join(CertificateRequest, Order.request_id == CertificateRequest.id)
                    .where(
                        IssuedCert.instance_id == instance.id,
                        CertificateRequest.generation == msg.generation,
                    )
                    .order_by(IssuedCert.created_at.desc(), IssuedCert.id.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
            expected_revision = (
                _derive_revision(msg.generation, matched_cert.leaf_fingerprint_sha256)
                if matched_cert is not None
                else None
            )
            if (
                matched_cert is None
                or msg.observed_revision != expected_revision
                or msg.served_fingerprint_sha256 != matched_cert.leaf_fingerprint_sha256
            ):
                session.add(
                    _audit(
                        actor=actor,
                        entity_type="server_certificate_instance",
                        entity_id=instance.id,
                        event_type="deployment_report_rejected_invalid",
                        detail={
                            "generation": msg.generation,
                            "deployment_epoch": msg.deployment_epoch,
                            "observed_revision": msg.observed_revision,
                            "served_fingerprint_sha256": msg.served_fingerprint_sha256,
                        },
                        now=ts,
                    )
                )
                return False
            instance.last_attempted_epoch = msg.deployment_epoch
            instance.observed_generation = msg.generation
            instance.observed_revision = msg.observed_revision
            instance.observed_fingerprint_sha256 = msg.served_fingerprint_sha256
            instance.last_error = None
        else:
            instance.last_attempted_epoch = msg.deployment_epoch
            instance.last_error = msg.logs or msg.outcome

        detail: dict[str, object] = {
            "generation": msg.generation,
            "deployment_epoch": msg.deployment_epoch,
            "observed_revision": msg.observed_revision,
            "served_fingerprint_sha256": msg.served_fingerprint_sha256,
            "cert_not_after": (
                msg.cert_not_after.isoformat()
                if msg.cert_not_after is not None
                else None
            ),
            "logs": msg.logs,
        }
        session.add(
            _audit(
                actor=actor,
                entity_type="server_certificate_instance",
                entity_id=instance.id,
                event_type=f"deployment_{msg.outcome}",
                detail=detail,
                now=ts,
            )
        )
        if msg.outcome in {"rolled_back", "rejected_validation"}:
            failure_alert = (
                f"deployment_{msg.outcome}",
                f"Deployment {msg.outcome} for {instance.sni_hostname} (epoch {msg.deployment_epoch})",
                {"instance_id": instance.id, "agent_id": agent_id, **detail},
            )
    if failure_alert is not None and on_failure is not None:
        event_type, summary, alert_detail = failure_alert
        await on_failure(event_type, summary, alert_detail)
    return True
