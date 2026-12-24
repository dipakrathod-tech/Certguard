from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from sqlalchemy import select

from certguard.controller.agents import (
    compute_desired_state,
    handle_csr_submitted,
    handle_deployment_reported,
)
from certguard.controller.db.models import (
    Agent,
    AuditLog,
    Base,
    CertificatePolicy,
    CertificateRequest,
    IssuedCert,
    Order,
    ServerCertificateInstance,
)
from certguard.controller.db.store import Store
from certguard.protocol.messages import CsrSubmitted, DeploymentReported


def _make_csr(
    identifiers: Sequence[str],
    *,
    rsa_key: bool = False,
) -> tuple[str, str]:
    key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey = (
        rsa.generate_private_key(65537, 2048)
        if rsa_key
        else ec.generate_private_key(ec.SECP256R1())
    )
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identifiers[0])]))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in identifiers]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")
    spki_der = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return csr_pem, hashlib.sha256(spki_der).hexdigest()


def _fake_cert_pem(identifiers: Sequence[str]) -> tuple[str, str, datetime]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    not_after = now + timedelta(days=90)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identifiers[0])]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in identifiers]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return pem, fp, not_after


async def _init_store(tmp_path: Path) -> Store:
    store = Store(f"sqlite+aiosqlite:///{tmp_path / 'sync.db'}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return store


async def _seed_basic(store: Store, now: datetime) -> None:
    async with store.write() as session:
        session.add_all(
            [
                Agent(
                    id="agent-1",
                    hostname="edge-1",
                    mtls_fingerprint="1" * 64,
                    cert_not_after=now + timedelta(days=30),
                    supported_adapters=["nginx"],
                    created_at=now,
                ),
                Agent(
                    id="agent-2",
                    hostname="edge-2",
                    mtls_fingerprint="2" * 64,
                    cert_not_after=now + timedelta(days=30),
                    supported_adapters=["nginx"],
                    created_at=now,
                ),
                CertificatePolicy(
                    id="pol-1",
                    identifiers=["example.com", "*.example.com"],
                    ca_environment="staging",
                    challenge_method="dns-01",
                    delegated_cname_target="_acme-challenge.auth.example.net",
                    key_algorithm="ecdsa-p256",
                    rekey=True,
                    caa_check_enabled=True,
                    created_at=now,
                    updated_at=now,
                ),
                ServerCertificateInstance(
                    id="inst-1",
                    policy_id="pol-1",
                    agent_id="agent-1",
                    desired_generation=1,
                    deployment_epoch=0,
                    listen_address="0.0.0.0",
                    listen_port=443,
                    sni_hostname="example.com",
                    adapter="nginx",
                    created_at=now,
                    updated_at=now,
                ),
            ]
        )


async def test_desired_state_csr_binding_and_deployment_fencing(tmp_path: Path) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    async with await _init_store(tmp_path) as store:
        await _seed_basic(store, now)

        # Initial snapshot asks for gen-1 CSR.
        snap = await compute_desired_state(store, "agent-1")
        assert len(snap.instances) == 1
        assert snap.instances[0].csr is not None
        assert snap.instances[0].csr.generation == 1
        assert snap.instances[0].deploy is None

        csr_pem, spki = _make_csr(("example.com", "*.example.com"))
        # Cross-agent spoofing rejected.
        assert (
            await handle_csr_submitted(
                store,
                "agent-2",
                CsrSubmitted(
                    instance_id="inst-1",
                    generation=1,
                    csr_pem=csr_pem,
                    public_key_spki_sha256=spki,
                ),
                now=now,
            )
            is False
        )
        # Wrong key algorithm rejected.
        rsa_csr, rsa_spki = _make_csr(("example.com", "*.example.com"), rsa_key=True)
        assert (
            await handle_csr_submitted(
                store,
                "agent-1",
                CsrSubmitted(
                    instance_id="inst-1",
                    generation=1,
                    csr_pem=rsa_csr,
                    public_key_spki_sha256=rsa_spki,
                ),
                now=now,
            )
            is False
        )
        # Wrong SPKI rejected.
        assert (
            await handle_csr_submitted(
                store,
                "agent-1",
                CsrSubmitted(
                    instance_id="inst-1",
                    generation=1,
                    csr_pem=csr_pem,
                    public_key_spki_sha256="f" * 64,
                ),
                now=now,
            )
            is False
        )
        # Wrong SAN rejected.
        bad_san_csr, bad_san_spki = _make_csr(("other.example.com",))
        assert (
            await handle_csr_submitted(
                store,
                "agent-1",
                CsrSubmitted(
                    instance_id="inst-1",
                    generation=1,
                    csr_pem=bad_san_csr,
                    public_key_spki_sha256=bad_san_spki,
                ),
                now=now,
            )
            is False
        )

        # Valid CSR accepted and calls on_accepted outside Store.write().
        unlocked_in_callback = False

        async def _on_accepted() -> None:
            nonlocal unlocked_in_callback
            assert not store._in_write.get()
            async with store.read() as read_session:
                req = (
                    await read_session.execute(select(CertificateRequest))
                ).scalar_one()
                assert req.submitted_by_agent_id == "agent-1"
            unlocked_in_callback = True

        assert (
            await handle_csr_submitted(
                store,
                "agent-1",
                CsrSubmitted(
                    instance_id="inst-1",
                    generation=1,
                    csr_pem=csr_pem,
                    public_key_spki_sha256=spki,
                ),
                on_accepted=_on_accepted,
                now=now,
            )
            is True
        )
        assert unlocked_in_callback

        # Duplicate identical CSR is an idempotent no-op.
        assert (
            await handle_csr_submitted(
                store,
                "agent-1",
                CsrSubmitted(
                    instance_id="inst-1",
                    generation=1,
                    csr_pem=csr_pem,
                    public_key_spki_sha256=spki,
                ),
                now=now,
            )
            is False
        )
        # Conflicting CSR for same generation is rejected.
        alt_csr, alt_spki = _make_csr(("example.com", "*.example.com"))
        assert (
            await handle_csr_submitted(
                store,
                "agent-1",
                CsrSubmitted(
                    instance_id="inst-1",
                    generation=1,
                    csr_pem=alt_csr,
                    public_key_spki_sha256=alt_spki,
                ),
                now=now,
            )
            is False
        )

        # Persist issued cert + epoch=1 and verify DeployDirective emission.
        cert_pem, cert_fp, not_after = _fake_cert_pem(("example.com", "*.example.com"))
        async with store.write() as session:
            req = (await session.execute(select(CertificateRequest))).scalar_one()
            session.add(
                Order(
                    id="ord-1",
                    request_id=req.id,
                    order_url="https://ca.test/ord/1",
                    status="valid",
                    certificate_chain_pem=cert_pem,
                    created_at=now,
                )
            )
            await session.flush()
            session.add(
                IssuedCert(
                    id="ic-1",
                    instance_id="inst-1",
                    order_id="ord-1",
                    cert_id="aki.serial",
                    leaf_fingerprint_sha256=cert_fp,
                    not_after=not_after,
                    fullchain_pem=cert_pem,
                    ca_environment="staging",
                    created_at=now,
                )
            )
            inst = await session.get(ServerCertificateInstance, "inst-1")
            assert inst is not None
            inst.deployment_epoch = 1

        snap2 = await compute_desired_state(store, "agent-1")
        assert len(snap2.instances) == 1
        assert snap2.instances[0].csr is None
        deploy = snap2.instances[0].deploy
        assert deploy is not None
        assert deploy.deployment_epoch == 1
        assert deploy.revision == f"gen-1-{cert_fp[:12]}"

        # Future epoch report rejected.
        assert (
            await handle_deployment_reported(
                store,
                "agent-1",
                DeploymentReported(
                    instance_id="inst-1",
                    generation=1,
                    deployment_epoch=9,
                    outcome="verified",
                    observed_revision=deploy.revision,
                    served_fingerprint_sha256=cert_fp,
                    cert_not_after=not_after,
                ),
                now=now,
            )
            is False
        )
        # Valid epoch 1 verified converges state.
        assert (
            await handle_deployment_reported(
                store,
                "agent-1",
                DeploymentReported(
                    instance_id="inst-1",
                    generation=1,
                    deployment_epoch=1,
                    outcome="verified",
                    observed_revision=deploy.revision,
                    served_fingerprint_sha256=cert_fp,
                    cert_not_after=not_after,
                ),
                now=now,
            )
            is True
        )
        assert (await compute_desired_state(store, "agent-1")).instances == ()

        # Manual retry (epoch=2) re-emits DeployDirective without a new CSR or Order.
        async with store.write() as session:
            inst = await session.get(ServerCertificateInstance, "inst-1")
            assert inst is not None
            inst.deployment_epoch = 2
        snap3 = await compute_desired_state(store, "agent-1")
        assert len(snap3.instances) == 1
        assert snap3.instances[0].csr is None
        assert snap3.instances[0].deploy is not None
        assert snap3.instances[0].deploy.deployment_epoch == 2

        # Out-of-order stale epoch 1 report is ignored.
        assert (
            await handle_deployment_reported(
                store,
                "agent-1",
                DeploymentReported(
                    instance_id="inst-1",
                    generation=1,
                    deployment_epoch=1,
                    outcome="rolled_back",
                    logs="stale late report",
                ),
                now=now,
            )
            is False
        )
        # Epoch 2 rejected_validation keeps observed_generation=1 and saves logs.
        assert (
            await handle_deployment_reported(
                store,
                "agent-1",
                DeploymentReported(
                    instance_id="inst-1",
                    generation=1,
                    deployment_epoch=2,
                    outcome="rejected_validation",
                    logs="nginx -t failed",
                ),
                now=now,
            )
            is True
        )
        async with store.read() as session:
            inst = await session.get(ServerCertificateInstance, "inst-1")
            assert inst is not None
            assert inst.observed_generation == 1
            assert inst.last_attempted_epoch == 2
            assert inst.last_error == "nginx -t failed"
            events = [
                row.event_type
                for row in (await session.execute(select(AuditLog))).scalars().all()
            ]
            assert "csr_accepted" in events
            assert "csr_rejected_unauthorized" in events
            assert "csr_rejected_conflict" in events
            assert "deployment_verified" in events
            assert "deployment_report_stale_ignored" in events
            assert "deployment_rejected_validation" in events
