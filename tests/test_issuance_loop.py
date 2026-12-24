from __future__ import annotations

import asyncio
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import select

from certguard.controller.acme.ari import compute_cert_id
from certguard.controller.acme.provider import (
    AcmeAccount,
    AcmeChallenge,
    AcmeChallengeResponse,
    AcmeError,
    AcmeOrder,
    AcmeOrderStatus,
)
from certguard.controller.acme.ratelimit import RateLimitGate
from certguard.controller.db.models import (
    Agent,
    AuditLog,
    Base,
    CertificatePolicy,
    CertificateRequest,
    Challenge,
    IssuedCert,
    Order,
    RateLimitBucket,
    ServerCertificateInstance,
)
from certguard.controller.db.store import Store
from certguard.controller.dns.caa import CaaLookupError, CaaQueryResponse
from certguard.controller.dns.solver import DnsApiError, DnsRecordRef
from certguard.controller.loops import IssuanceLoop


class _MutableClock:
    def __init__(self, current: datetime) -> None:
        self.current = current

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


def _make_csr_pem(identifiers: Sequence[str]) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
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


def _make_leaf_cert_pem(
    identifiers: Sequence[str],
    *,
    serial_number: int,
    not_before: datetime,
    not_after: datetime,
    aki_bytes: bytes = b"\x01\x02\x03\x04\x05\x06\x07\x08",
) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identifiers[0])])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(serial_number)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in identifiers]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier(
                key_identifier=aki_bytes,
                authority_cert_issuer=None,
                authority_cert_serial_number=None,
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


class _FakeSolver:
    def __init__(self, store: Store, *, propagate: bool = True) -> None:
        self._store = store
        self.propagate = propagate
        self._next_id = 1
        self.records: dict[str, DnsRecordRef] = {}
        self.presented: list[tuple[str, str]] = []
        self.verified: list[tuple[str, str]] = []
        self.cleaned: list[DnsRecordRef] = []
        self.fail_cleanup = False

    def _assert_unlocked(self) -> None:
        assert not self._store._write_lock.locked()
        assert not self._store._in_write.get()

    async def present(self, record_name: str, record_value: str) -> DnsRecordRef:
        self._assert_unlocked()
        self.presented.append((record_name, record_value))
        for ref in self.records.values():
            if ref.record_name == record_name and ref.record_value == record_value:
                return ref
        ref = DnsRecordRef(
            zone_id="zone-1",
            record_id=f"rec-{self._next_id}",
            record_name=record_name,
            record_value=record_value,
        )
        self._next_id += 1
        self.records[ref.record_id] = ref
        return ref

    async def verify_propagation(self, record_name: str, record_value: str) -> bool:
        self._assert_unlocked()
        self.verified.append((record_name, record_value))
        return self.propagate

    async def cleanup(self, ref: DnsRecordRef) -> None:
        self._assert_unlocked()
        if self.fail_cleanup:
            raise DnsApiError("simulated cleanup failure")
        self.cleaned.append(ref)
        self.records.pop(ref.record_id, None)


class _FakeOrderState:
    def __init__(
        self,
        order_url: str,
        identifiers: tuple[str, ...],
        *,
        replaces_cert_id: str | None,
        expires_at: datetime,
    ) -> None:
        self.order_url = order_url
        self.identifiers = identifiers
        self.replaces_cert_id = replaces_cert_id
        self.expires_at = expires_at
        self.status: AcmeOrderStatus = "pending"
        self.finalize_url = f"{order_url}/finalize"
        self.certificate_url: str | None = None
        self.error: str | None = None
        self.challenges: dict[str, dict[str, str]] = {}
        for idx, ident in enumerate(identifiers):
            authz_ident = ident.removeprefix("*.")
            self.challenges[ident] = {
                "authorization_url": f"{order_url}/authz/{idx}",
                "authorization_status": "pending",
                "challenge_url": f"{order_url}/chal/{idx}",
                "token": f"tok-{order_url.rsplit('/', 1)[-1]}-{idx}",
                "dns_record_name": f"_acme-challenge.{authz_ident}",
                "dns_record_value": f"val-{order_url.rsplit('/', 1)[-1]}-{idx}",
                "status": "pending",
            }

    def to_order(self) -> AcmeOrder:
        return AcmeOrder(
            order_url=self.order_url,
            status=self.status,
            identifiers=self.identifiers,
            authorizations=tuple(
                data["authorization_url"] for data in self.challenges.values()
            ),
            finalize_url=self.finalize_url,
            certificate_url=self.certificate_url,
            expires_at=self.expires_at,
            replaces_cert_id=self.replaces_cert_id,
            error=self.error,
        )

    def to_challenges(self) -> tuple[AcmeChallenge, ...]:
        items: list[AcmeChallenge] = []
        for ident, data in self.challenges.items():
            items.append(
                AcmeChallenge(
                    identifier=ident,
                    wildcard=ident.startswith("*."),
                    authorization_url=data["authorization_url"],
                    authorization_status=data[
                        "authorization_status"
                    ],  # type: ignore[arg-type]
                    challenge_url=data["challenge_url"],
                    challenge_type="dns-01",
                    token=data["token"],
                    dns_record_name=data["dns_record_name"],
                    dns_record_value=data["dns_record_value"],
                    status=data["status"],  # type: ignore[arg-type]
                    error=self.error if data["status"] == "invalid" else None,
                )
            )
        return tuple(items)


class _FakeAcme:
    def __init__(self, store: Store, clock: _MutableClock) -> None:
        self._store = store
        self._clock = clock
        self._next_order = 1
        self._next_serial = 100
        self.orders: dict[str, _FakeOrderState] = {}
        self.certs: dict[str, str] = {}
        self.create_order_calls: list[tuple[tuple[str, ...], str | None]] = []
        self.submit_calls: list[str] = []
        self.finalize_calls: list[str] = []
        self.download_calls: list[str] = []
        self.create_order_error: AcmeError | None = None
        self.auto_ready_on_submit = True
        self.auto_valid_on_finalize = True
        self.invalid_on_submit = False

    def _assert_unlocked(self) -> None:
        assert not self._store._write_lock.locked()
        assert not self._store._in_write.get()

    async def create_account(
        self, contact_emails: Sequence[str], *, terms_of_service_agreed: bool = True
    ) -> AcmeAccount:
        self._assert_unlocked()
        return AcmeAccount(
            account_url="https://acme.test/acct/1",
            status="valid",
            contacts=tuple(contact_emails),
        )

    async def create_order(
        self, identifiers: Sequence[str], *, replaces_cert_id: str | None = None
    ) -> AcmeOrder:
        self._assert_unlocked()
        ident_tuple = tuple(identifiers)
        self.create_order_calls.append((ident_tuple, replaces_cert_id))
        if self.create_order_error is not None:
            raise self.create_order_error
        order_num = self._next_order
        self._next_order += 1
        order_url = f"https://acme.test/order/{order_num}"
        state = _FakeOrderState(
            order_url,
            ident_tuple,
            replaces_cert_id=replaces_cert_id,
            expires_at=self._clock.current + timedelta(days=7),
        )
        self.orders[order_url] = state
        return state.to_order()

    async def get_challenges(self, order: AcmeOrder) -> tuple[AcmeChallenge, ...]:
        self._assert_unlocked()
        return self.orders[order.order_url].to_challenges()

    async def submit_challenge_ready(
        self, challenge: AcmeChallenge
    ) -> AcmeChallengeResponse:
        self._assert_unlocked()
        self.submit_calls.append(challenge.identifier)
        for state in self.orders.values():
            data = state.challenges.get(challenge.identifier)
            if data is not None and data["challenge_url"] == challenge.challenge_url:
                if self.invalid_on_submit:
                    data["status"] = "invalid"
                    data["authorization_status"] = "invalid"
                    state.status = "invalid"
                    state.error = "TXT validation failed"
                    return AcmeChallengeResponse(
                        challenge_url=challenge.challenge_url,
                        status="invalid",
                        error=state.error,
                    )
                if self.auto_ready_on_submit:
                    data["status"] = "valid"
                    data["authorization_status"] = "valid"
                    if all(
                        ch["authorization_status"] == "valid"
                        for ch in state.challenges.values()
                    ):
                        state.status = "ready"
                    return AcmeChallengeResponse(
                        challenge_url=challenge.challenge_url,
                        status="valid",
                    )
                data["status"] = "processing"
                return AcmeChallengeResponse(
                    challenge_url=challenge.challenge_url,
                    status="processing",
                )
        raise AssertionError(f"unknown challenge URL {challenge.challenge_url}")

    async def poll_order(self, order_url: str) -> AcmeOrder:
        self._assert_unlocked()
        return self.orders[order_url].to_order()

    async def finalize_order(self, order: AcmeOrder, csr_pem: bytes | str) -> AcmeOrder:
        self._assert_unlocked()
        self.finalize_calls.append(order.order_url)
        state = self.orders[order.order_url]
        assert csr_pem
        if self.auto_valid_on_finalize:
            cert_url = f"{order.order_url}/cert"
            serial = self._next_serial
            self._next_serial += 1
            pem = _make_leaf_cert_pem(
                state.identifiers,
                serial_number=serial,
                not_before=self._clock.current - timedelta(minutes=5),
                not_after=self._clock.current + timedelta(days=90),
            )
            self.certs[cert_url] = pem
            state.certificate_url = cert_url
            state.status = "valid"
        else:
            state.status = "processing"
        return state.to_order()

    async def download_certificate(self, certificate_url: str) -> str:
        self._assert_unlocked()
        self.download_calls.append(certificate_url)
        return self.certs[certificate_url]

    async def revoke_certificate(
        self, cert_pem: bytes | str, *, reason: int = 0
    ) -> None:
        self._assert_unlocked()


async def _init_store(tmp_path: Path) -> Store:
    db_path = tmp_path / "certguard.sqlite3"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return store


async def _seed_instance(
    store: Store,
    *,
    now: datetime,
    identifiers: tuple[str, ...] = ("example.com", "*.example.com"),
    delegated_cname_target: str = "_acme-challenge.auth.example.net.",
    caa_check_enabled: bool = True,
    policy_id: str = "pol-1",
    agent_id: str = "agent-1",
    instance_id: str = "inst-1",
    request_id: str = "req-1",
    generation: int = 1,
    create_agent_and_policy: bool = True,
) -> str:
    csr_pem = _make_csr_pem(identifiers)
    async with store.write() as session:
        if create_agent_and_policy:
            session.add(
                CertificatePolicy(
                    id=policy_id,
                    identifiers=list(identifiers),
                    ca_environment="production",
                    challenge_method="dns-01",
                    delegated_cname_target=delegated_cname_target,
                    key_algorithm="ecdsa-p256",
                    rekey=True,
                    caa_check_enabled=caa_check_enabled,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                Agent(
                    id=agent_id,
                    hostname="edge-1.example.com",
                    mtls_fingerprint="a" * 64,
                    cert_not_after=now + timedelta(days=365),
                    supported_adapters=["nginx"],
                    created_at=now,
                )
            )
            session.add(
                ServerCertificateInstance(
                    id=instance_id,
                    policy_id=policy_id,
                    agent_id=agent_id,
                    desired_generation=generation,
                    listen_address="0.0.0.0",
                    listen_port=443,
                    sni_hostname="example.com",
                    adapter="nginx",
                    created_at=now,
                    updated_at=now,
                )
            )
            await session.flush()
        session.add(
            CertificateRequest(
                id=request_id,
                instance_id=instance_id,
                generation=generation,
                csr_pem=csr_pem,
                public_key_spki_sha256="b" * 64,
                submitted_by_agent_id=agent_id,
                created_at=now,
            )
        )
    return csr_pem


async def _allow_caa(_domain: str) -> CaaQueryResponse:
    return CaaQueryResponse(records=(), dnssec_authenticated=False)


async def test_happy_path_delegated_dns_additive_and_callback_unlocked(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now)
        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store, propagate=True)
        callbacks: list[str] = []

        async def on_state_change(agent_id: str) -> None:
            assert not store._write_lock.locked()
            assert not store._in_write.get()
            async with store.write() as session:
                assert session.is_active
            callbacks.append(agent_id)

        loop = IssuanceLoop(
            store,
            acme,
            solver,
            caa_resolver=_allow_caa,
            clock=clock,
            on_state_change=on_state_change,
        )

        summary = await loop.run_once()
        assert summary.processed_requests == 1
        assert summary.orders_created == 1
        assert summary.certs_issued == 1
        assert summary.waiting_dns == 0
        assert summary.waiting_ca == 0
        assert summary.failed == 0

        # Both identifiers used the normalized delegated CNAME target and never _acme-challenge.example.com.
        assert [name for name, _ in solver.presented] == [
            "_acme-challenge.auth.example.net",
            "_acme-challenge.auth.example.net",
        ]
        assert len({val for _, val in solver.presented}) == 2
        assert len(solver.cleaned) == 2
        assert solver.records == {}
        assert callbacks == ["agent-1"]

        async with store.read() as session:
            orders = list((await session.execute(select(Order))).scalars().all())
            assert len(orders) == 1
            assert orders[0].status == "valid"
            assert orders[0].certificate_chain_pem is not None

            challenges = list(
                (await session.execute(select(Challenge))).scalars().all()
            )
            assert {ch.identifier for ch in challenges} == {
                "example.com",
                "*.example.com",
            }
            assert {ch.dns_record_name for ch in challenges} == {
                "_acme-challenge.auth.example.net"
            }
            assert {ch.status for ch in challenges} == {"valid"}

            issued = list((await session.execute(select(IssuedCert))).scalars().all())
            assert len(issued) == 1
            assert issued[0].order_id == orders[0].id
            assert issued[0].cert_id == compute_cert_id(orders[0].certificate_chain_pem)

            buckets = list(
                (await session.execute(select(RateLimitBucket))).scalars().all()
            )
            assert len(buckets) == 1
            assert buckets[0].order_id == orders[0].id
            assert buckets[0].ari_exempt is False

            events = [
                row.event_type
                for row in (await session.execute(select(AuditLog))).scalars().all()
            ]
            assert "caa_preflight_checked" in events
            assert "order_created" in events
            assert "order_finalized" in events
            assert "certificate_issued" in events

        # Second tick is a clean no-op.
        second = await loop.run_once()
        assert second.processed_requests == 0
        assert second.orders_created == 0
        assert second.certs_issued == 0


async def test_multi_tick_waits_for_dns_propagation_before_submit(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now)
        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store, propagate=False)
        loop = IssuanceLoop(
            store,
            acme,
            solver,
            caa_resolver=_allow_caa,
            clock=clock,
        )

        tick1 = await loop.run_once()
        assert tick1.orders_created == 1
        assert tick1.waiting_dns == 1
        assert tick1.certs_issued == 0
        assert acme.submit_calls == []
        assert len(solver.records) == 2

        solver.propagate = True
        clock.advance(timedelta(seconds=10))
        tick2 = await loop.run_once()
        assert tick2.orders_created == 0
        assert tick2.waiting_dns == 0
        assert tick2.certs_issued == 1
        assert set(acme.submit_calls) == {"example.com", "*.example.com"}
        assert solver.records == {}


async def test_crash_recovery_after_saving_chain_pem_skips_new_order(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now)
        fullchain_pem = _make_leaf_cert_pem(
            ("example.com", "*.example.com"),
            serial_number=999,
            not_before=now - timedelta(hours=1),
            not_after=now + timedelta(days=90),
        )
        async with store.write() as session:
            session.add(
                Order(
                    id="order-existing",
                    request_id="req-1",
                    order_url="https://acme.test/order/existing",
                    status="valid",
                    replaces_cert_id=None,
                    expires_at=now + timedelta(days=7),
                    certificate_chain_pem=fullchain_pem,
                    created_at=now,
                )
            )

        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        summary = await loop.run_once()
        assert summary.processed_requests == 1
        assert summary.orders_created == 0
        assert summary.certs_issued == 1
        assert acme.create_order_calls == []
        assert acme.download_calls == []

        async with store.read() as session:
            issued = list((await session.execute(select(IssuedCert))).scalars().all())
            assert len(issued) == 1
            assert issued[0].order_id == "order-existing"
            assert issued[0].cert_id == compute_cert_id(fullchain_pem)


async def test_caa_preflight_block_logs_dnssec_guidance_and_skips_order(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now, caa_check_enabled=True)
        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store)

        async def caa_resolver(domain: str) -> CaaQueryResponse:
            if domain == "example.com":
                return CaaQueryResponse(
                    records=(
                        (0, "issue", "letsencrypt.org"),
                        (0, "issuewild", ";"),
                    ),
                    dnssec_authenticated=True,
                )
            return CaaQueryResponse(records=(), dnssec_authenticated=True)

        loop = IssuanceLoop(
            store,
            acme,
            solver,
            caa_resolver=caa_resolver,
            expected_account_uri="https://acme.test/acct/1",
            clock=clock,
        )

        summary = await loop.run_once()
        assert summary.caa_blocked == 1
        assert summary.orders_created == 0
        assert acme.create_order_calls == []

        async with store.read() as session:
            buckets = list(
                (await session.execute(select(RateLimitBucket))).scalars().all()
            )
            assert buckets == []
            instance = await session.get(ServerCertificateInstance, "inst-1")
            assert instance is not None
            assert instance.last_error is not None
            assert "DNSSEC" in instance.last_error

            logs = list((await session.execute(select(AuditLog))).scalars().all())
            checked_logs = [l for l in logs if l.event_type == "caa_preflight_checked"]
            blocked_logs = [l for l in logs if l.event_type == "caa_preflight_blocked"]
            assert len(checked_logs) == 2
            assert any(
                log.detail_json["dnssec_active"] is True
                and log.detail_json["guidance"]
                for log in checked_logs
            )
            assert len(blocked_logs) == 1
            assert blocked_logs[0].detail_json["dnssec_active"] is True
            assert blocked_logs[0].detail_json["guidance"]


async def test_caa_lookup_error_records_failure_without_order(tmp_path: Path) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now, caa_check_enabled=True)
        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store)

        async def failing_caa(_domain: str) -> CaaQueryResponse:
            raise CaaLookupError("SERVFAIL from resolver")

        loop = IssuanceLoop(
            store,
            acme,
            solver,
            caa_resolver=failing_caa,
            clock=clock,
        )

        summary = await loop.run_once()
        assert summary.failed == 1
        assert summary.orders_created == 0
        assert acme.create_order_calls == []

        async with store.read() as session:
            logs = [
                l.event_type
                for l in (await session.execute(select(AuditLog))).scalars().all()
            ]
            assert "caa_preflight_failed" in logs


async def test_rate_limit_blocks_override_and_single_use_ari_exemption(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    identifiers = ("example.com", "*.example.com")
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now, identifiers=identifiers, request_id="req-6")

        gate = RateLimitGate(max_certificates=5, window=timedelta(days=7))
        # Seed 5 recent non-ARI orders/buckets.
        async with store.write() as session:
            for i in range(5):
                session.add(
                    CertificateRequest(
                        id=f"req-hist-{i}",
                        instance_id="inst-1",
                        generation=1,
                        csr_pem=_make_csr_pem(identifiers),
                        public_key_spki_sha256="c" * 64,
                        submitted_by_agent_id="agent-1",
                        created_at=now - timedelta(days=2, hours=i),
                    )
                )
                await session.flush()
                session.add(
                    Order(
                        id=f"order-hist-{i}",
                        request_id=f"req-hist-{i}",
                        order_url=f"https://acme.test/hist/{i}",
                        status="valid",
                        replaces_cert_id=None,
                        expires_at=now + timedelta(days=5),
                        certificate_chain_pem=None,
                        created_at=now - timedelta(days=2, hours=i),
                    )
                )
                await session.flush()
                bucket = await gate.check_and_reserve(
                    session,
                    identifiers,
                    "production",
                    is_ari_replace=False,
                    now=now - timedelta(days=2, hours=i),
                )
                await gate.attach_order(session, bucket.id, f"order-hist-{i}")

        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store)
        loop = IssuanceLoop(
            store,
            acme,
            solver,
            rate_limit_gate=gate,
            caa_resolver=_allow_caa,
            clock=clock,
        )

        # 6th non-ARI order is blocked.
        blocked = await loop.run_once()
        assert blocked.rate_limited == 1
        assert blocked.orders_created == 0
        assert acme.create_order_calls == []

        async with store.read() as session:
            events = [
                row.event_type
                for row in (await session.execute(select(AuditLog))).scalars().all()
            ]
            assert "rate_limit_blocked" in events

        # Operator override permits the 6th order.
        override_summary = await loop.run_once(override_request_ids=("req-6",))
        assert override_summary.rate_limited == 0
        assert override_summary.orders_created == 1
        assert override_summary.certs_issued == 1

        # Make the newly issued cert ARI-eligible for replacement.
        async with store.write() as session:
            issued_cert = (
                await session.execute(
                    select(IssuedCert).order_by(IssuedCert.created_at.desc()).limit(1)
                )
            ).scalar_one()
            old_cert_id = issued_cert.cert_id
            issued_cert.ari_window_start = now - timedelta(minutes=1)
            issued_cert.ari_window_end = now + timedelta(days=2)
            instance = await session.get(ServerCertificateInstance, "inst-1")
            assert instance is not None
            instance.desired_generation = 2
            session.add(
                CertificateRequest(
                    id="req-ari-1",
                    instance_id="inst-1",
                    generation=2,
                    csr_pem=_make_csr_pem(identifiers),
                    public_key_spki_sha256="d" * 64,
                    submitted_by_agent_id="agent-1",
                    created_at=now,
                )
            )

        # Simulate the first ARI replacement order failing invalid so a second attempt is made.
        acme.auto_valid_on_finalize = False
        acme.invalid_on_submit = True
        clock.advance(timedelta(minutes=1))
        ari_first = await loop.run_once()
        assert ari_first.orders_created == 1
        assert ari_first.failed == 1
        assert acme.create_order_calls[-1][1] == old_cert_id

        async with store.read() as session:
            ari_order = (
                await session.execute(
                    select(Order).where(Order.request_id == "req-ari-1")
                )
            ).scalar_one()
            assert ari_order.replaces_cert_id == old_cert_id
            ari_bucket = (
                await session.execute(
                    select(RateLimitBucket).where(
                        RateLimitBucket.order_id == ari_order.id
                    )
                )
            ).scalar_one()
            assert ari_bucket.ari_exempt is True

        # Second attempt for the same unreplaced cert does NOT get ARI exemption.
        async with store.write() as session:
            instance = await session.get(ServerCertificateInstance, "inst-1")
            assert instance is not None
            instance.desired_generation = 3
            session.add(
                CertificateRequest(
                    id="req-ari-2",
                    instance_id="inst-1",
                    generation=3,
                    csr_pem=_make_csr_pem(identifiers),
                    public_key_spki_sha256="e" * 64,
                    submitted_by_agent_id="agent-1",
                    created_at=clock.current,
                )
            )

        acme.invalid_on_submit = False
        acme.auto_valid_on_finalize = True
        ari_second = await loop.run_once()
        assert ari_second.rate_limited == 1
        assert ari_second.orders_created == 0
        assert len(acme.create_order_calls) == 2


async def test_create_order_failure_releases_unlinked_reservation(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now)
        acme = _FakeAcme(store, clock)
        acme.create_order_error = AcmeError("upstream error", error_type="serverInternal")
        solver = _FakeSolver(store)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        summary = await loop.run_once()
        assert summary.failed == 1
        assert summary.orders_created == 0

        async with store.read() as session:
            buckets = list(
                (await session.execute(select(RateLimitBucket))).scalars().all()
            )
            assert buckets == []
            instance = await session.get(ServerCertificateInstance, "inst-1")
            assert instance is not None
            assert instance.last_error == "upstream error"
            events = [
                row.event_type
                for row in (await session.execute(select(AuditLog))).scalars().all()
            ]
            assert "order_create_failed" in events


async def test_invalid_order_logs_once_and_does_not_create_replacement_order(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now)
        acme = _FakeAcme(store, clock)
        acme.invalid_on_submit = True
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        first = await loop.run_once()
        assert first.orders_created == 1
        assert first.failed == 1
        assert len(acme.create_order_calls) == 1
        assert solver.records == {}

        second = await loop.run_once()
        assert second.orders_created == 0
        assert second.failed == 1
        assert len(acme.create_order_calls) == 1

        async with store.read() as session:
            instance = await session.get(ServerCertificateInstance, "inst-1")
            assert instance is not None
            assert instance.last_error is not None
            invalid_logs = list(
                (
                    await session.execute(
                        select(AuditLog).where(AuditLog.event_type == "order_invalid")
                    )
                )
                .scalars()
                .all()
            )
            assert len(invalid_logs) == 1


async def test_run_wakes_and_stops_cleanly(tmp_path: Path) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now)
        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store, propagate=True)
        issued_event = asyncio.Event()

        async def on_state_change(_agent_id: str) -> None:
            issued_event.set()

        loop = IssuanceLoop(
            store,
            acme,
            solver,
            caa_resolver=_allow_caa,
            poll_interval_seconds=60.0,
            clock=clock,
            on_state_change=on_state_change,
        )
        stop_event = asyncio.Event()
        task = asyncio.create_task(loop.run(stop_event))
        loop.wake()
        await asyncio.wait_for(issued_event.wait(), timeout=2.0)
        stop_event.set()
        loop.wake()
        await asyncio.wait_for(task, timeout=2.0)
