from __future__ import annotations

import asyncio
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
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
    AcmeAlreadyReplacedError,
    AcmeBadNonceError,
    AcmeChallenge,
    AcmeChallengeResponse,
    AcmeError,
    AcmeOrder,
    AcmeOrderStatus,
    AcmeRateLimitError,
    AcmeSubproblem,
    AcmeTransportError,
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
    def __init__(
        self,
        store: Store,
        clock: _MutableClock,
        *,
        account_url: str | None = "https://acme.test/acct/1",
    ) -> None:
        self._store = store
        self._clock = clock
        self._account_url = account_url
        self._next_order = 1
        self._next_serial = 100
        self.orders: dict[str, _FakeOrderState] = {}
        self.certs: dict[str, str] = {}
        self.create_order_calls: list[tuple[tuple[str, ...], str | None]] = []
        self.submit_calls: list[str] = []
        self.finalize_calls: list[str] = []
        self.download_calls: list[str] = []
        self.create_order_error: AcmeError | None = None
        self.create_order_errors: list[AcmeError] = []
        self.auto_ready_on_submit = True
        self.auto_valid_on_finalize = True
        self.invalid_on_submit = False

    @property
    def account_url(self) -> str | None:
        return self._account_url

    def _assert_unlocked(self) -> None:
        assert not self._store._write_lock.locked()
        assert not self._store._in_write.get()

    async def create_account(
        self, contact_emails: Sequence[str], *, terms_of_service_agreed: bool = True
    ) -> AcmeAccount:
        self._assert_unlocked()
        return AcmeAccount(
            account_url=self._account_url or "https://acme.test/acct/1",
            status="valid",
            contacts=tuple(contact_emails),
        )

    async def create_order(
        self, identifiers: Sequence[str], *, replaces_cert_id: str | None = None
    ) -> AcmeOrder:
        self._assert_unlocked()
        ident_tuple = tuple(identifiers)
        self.create_order_calls.append((ident_tuple, replaces_cert_id))
        if self.create_order_errors:
            raise self.create_order_errors.pop(0)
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
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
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
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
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
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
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
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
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
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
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
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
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
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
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
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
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
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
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


async def _seed_ari_predecessor(
    store: Store,
    *,
    now: datetime,
    cert_identifiers: tuple[str, ...] = ("example.com", "*.example.com"),
    policy_identifiers: tuple[str, ...] = ("example.com", "*.example.com"),
    policy_ca_environment: str = "production",
    cert_ca_environment: str | None = "production",
    cert_account_url: str | None = "https://acme.test/acct/1",
    ari_replace_attempted_at: datetime | None = None,
    ari_replace_rejected_at: datetime | None = None,
) -> tuple[str, str]:
    await _seed_instance(
        store,
        now=now,
        identifiers=policy_identifiers,
        request_id="req-old",
        generation=1,
    )
    async with store.write() as session:
        policy = await session.get(CertificatePolicy, "pol-1")
        assert policy is not None
        policy.ca_environment = policy_ca_environment

        old_pem = _make_leaf_cert_pem(
            cert_identifiers,
            serial_number=555,
            not_before=now - timedelta(days=30),
            not_after=now + timedelta(days=60),
        )
        old_cert_id = compute_cert_id(old_pem)
        session.add(
            Order(
                id="order-old",
                request_id="req-old",
                order_url="https://acme.test/order/old",
                status="valid",
                replaces_cert_id=None,
                expires_at=now + timedelta(days=7),
                certificate_chain_pem=old_pem,
                created_at=now - timedelta(days=30),
            )
        )
        await session.flush()
        session.add(
            IssuedCert(
                id="cert-old",
                instance_id="inst-1",
                order_id="order-old",
                cert_id=old_cert_id,
                leaf_fingerprint_sha256="f" * 64,
                not_after=now + timedelta(days=60),
                fullchain_pem=old_pem,
                ari_window_start=now - timedelta(minutes=5),
                ari_window_end=now + timedelta(days=2),
                ca_environment=cert_ca_environment,
                account_url=cert_account_url,
                ari_replace_attempted_at=ari_replace_attempted_at,
                ari_replace_rejected_at=ari_replace_rejected_at,
                created_at=now - timedelta(days=30),
            )
        )
        instance = await session.get(ServerCertificateInstance, "inst-1")
        assert instance is not None
        instance.desired_generation = 2
        session.add(
            CertificateRequest(
                id="req-new",
                instance_id="inst-1",
                generation=2,
                csr_pem=_make_csr_pem(policy_identifiers),
                public_key_spki_sha256="9" * 64,
                submitted_by_agent_id="agent-1",
                created_at=now,
            )
        )
    return "cert-old", old_cert_id


async def _fill_non_ari_quota(
    store: Store,
    gate: RateLimitGate,
    *,
    identifiers: tuple[str, ...],
    ca_environment: str,
    now: datetime,
    count: int = 5,
) -> None:
    async with store.write() as session:
        for i in range(count):
            await gate.check_and_reserve(
                session,
                identifiers,
                ca_environment,
                is_ari_replace=False,
                now=now - timedelta(days=1, hours=i),
            )


async def test_already_replaced_409_falls_back_to_non_ari_under_quota(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        cert_row_id, old_cert_id = await _seed_ari_predecessor(store, now=now)
        acme = _FakeAcme(store, clock)
        acme.create_order_errors.append(
            AcmeAlreadyReplacedError(
                "already replaced",
                status_code=409,
                error_type="urn:ietf:params:acme:error:alreadyReplaced",
                detail="certificate already has a replacement order",
                subproblems=(
                    AcmeSubproblem(
                        error_type="urn:ietf:params:acme:error:alreadyReplaced",
                        detail="replaced earlier",
                        identifier="example.com",
                    ),
                ),
            )
        )
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        summary = await loop.run_once()
        assert summary.orders_created == 1
        assert summary.certs_issued == 1
        assert summary.failed == 0
        assert summary.rate_limited == 0
        assert [replaces for _, replaces in acme.create_order_calls] == [
            old_cert_id,
            None,
        ]

        async with store.read() as session:
            old_cert = await session.get(IssuedCert, cert_row_id)
            assert old_cert is not None
            assert old_cert.ari_replace_attempted_at == now
            assert old_cert.ari_replace_rejected_at == now

            new_order = (
                await session.execute(select(Order).where(Order.request_id == "req-new"))
            ).scalar_one()
            assert new_order.replaces_cert_id is None

            buckets = list(
                (await session.execute(select(RateLimitBucket))).scalars().all()
            )
            assert len(buckets) == 1
            assert buckets[0].ari_exempt is False
            assert buckets[0].order_id == new_order.id
            assert buckets[0].request_id == "req-new"
            assert buckets[0].replaces_cert_id is None

            new_cert = (
                await session.execute(
                    select(IssuedCert).where(IssuedCert.order_id == new_order.id)
                )
            ).scalar_one()
            assert new_cert.ca_environment == "production"
            assert new_cert.account_url == "https://acme.test/acct/1"

            logs = list((await session.execute(select(AuditLog))).scalars().all())
            caa_logs = [l for l in logs if l.event_type == "caa_preflight_checked"]
            assert len(caa_logs) == 2
            failed_logs = [l for l in logs if l.event_type == "order_create_failed"]
            assert len(failed_logs) == 1
            assert failed_logs[0].detail_json["status_code"] == 409
            assert failed_logs[0].detail_json["replaces_rejected"] is True
            assert failed_logs[0].detail_json["subproblems"] == [
                {
                    "type": "urn:ietf:params:acme:error:alreadyReplaced",
                    "detail": "replaced earlier",
                    "identifier": "example.com",
                }
            ]

        # Later generation targeting the same rejected predecessor never re-sends replaces.
        async with store.write() as session:
            new_cert = (
                await session.execute(
                    select(IssuedCert).where(IssuedCert.id != cert_row_id)
                )
            ).scalar_one()
            await session.delete(new_cert)
            instance = await session.get(ServerCertificateInstance, "inst-1")
            assert instance is not None
            instance.desired_generation = 3
            session.add(
                CertificateRequest(
                    id="req-3",
                    instance_id="inst-1",
                    generation=3,
                    csr_pem=_make_csr_pem(("example.com", "*.example.com")),
                    public_key_spki_sha256="8" * 64,
                    submitted_by_agent_id="agent-1",
                    created_at=clock.current + timedelta(minutes=1),
                )
            )
        clock.advance(timedelta(minutes=1))
        third = await loop.run_once()
        assert third.orders_created == 1
        assert acme.create_order_calls[-1][1] is None


async def test_already_replaced_409_when_quota_full_blocks_without_retry_loop(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    gate = RateLimitGate(max_certificates=5, window=timedelta(days=7))
    async with await _init_store(tmp_path) as store:
        cert_row_id, old_cert_id = await _seed_ari_predecessor(store, now=now)
        await _fill_non_ari_quota(
            store,
            gate,
            identifiers=("example.com", "*.example.com"),
            ca_environment="production",
            now=now,
        )
        acme = _FakeAcme(store, clock)
        acme.create_order_errors.append(
            AcmeAlreadyReplacedError(
                "already replaced",
                status_code=409,
                error_type="urn:ietf:params:acme:error:alreadyReplaced",
                detail="already replaced",
            )
        )
        solver = _FakeSolver(store)
        loop = IssuanceLoop(
            store,
            acme,
            solver,
            rate_limit_gate=gate,
            caa_resolver=_allow_caa,
            clock=clock,
        )

        first = await loop.run_once()
        assert first.rate_limited == 1
        assert first.orders_created == 0
        assert [replaces for _, replaces in acme.create_order_calls] == [old_cert_id]

        # Subsequent ticks block cleanly without calling create_order again.
        clock.advance(timedelta(minutes=10))
        second = await loop.run_once()
        assert second.rate_limited == 1
        assert second.orders_created == 0
        assert len(acme.create_order_calls) == 1

        async with store.read() as session:
            old_cert = await session.get(IssuedCert, cert_row_id)
            assert old_cert is not None
            assert old_cert.ari_replace_rejected_at == now
            assert (
                await session.execute(select(Order).where(Order.request_id == "req-new"))
            ).scalar_one_or_none() is None
            buckets = list(
                (await session.execute(select(RateLimitBucket))).scalars().all()
            )
            assert len(buckets) == 5
            assert all(not b.ari_exempt for b in buckets)
            events = [
                row.event_type
                for row in (await session.execute(select(AuditLog))).scalars().all()
            ]
            assert "rate_limit_blocked" in events


async def test_legacy_conflict_replacement_triggers_same_fallback(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        cert_row_id, old_cert_id = await _seed_ari_predecessor(store, now=now)
        acme = _FakeAcme(store, clock)
        # Plain AcmeError carrying legacy HTTP 409 conflict + replacement detail.
        acme.create_order_errors.append(
            AcmeError(
                "conflict on replaces",
                status_code=409,
                error_type="urn:ietf:params:acme:error:conflict",
                detail="Replaces certificate already has a replacement order",
            )
        )
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        summary = await loop.run_once()
        assert summary.orders_created == 1
        assert summary.certs_issued == 1
        assert [replaces for _, replaces in acme.create_order_calls] == [
            old_cert_id,
            None,
        ]
        async with store.read() as session:
            old_cert = await session.get(IssuedCert, cert_row_id)
            assert old_cert is not None
            assert old_cert.ari_replace_rejected_at == now


@pytest.mark.parametrize(
    ("kwargs", "client_account_url"),
    [
        ({"policy_ca_environment": "production", "cert_ca_environment": "staging"}, "https://acme.test/acct/1"),
        ({"cert_account_url": "https://acme.test/acct/other"}, "https://acme.test/acct/1"),
        ({"cert_ca_environment": None, "cert_account_url": None}, "https://acme.test/acct/1"),
        ({"cert_identifiers": ("old.example.org",), "policy_identifiers": ("new.example.net",)}, "https://acme.test/acct/1"),
        ({"cert_account_url": "https://acme.test/acct/1"}, None),
    ],
)
async def test_provenance_and_identifier_overlap_checks_skip_replaces(
    tmp_path: Path,
    kwargs: dict[str, object],
    client_account_url: str | None,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_ari_predecessor(store, now=now, **kwargs)  # type: ignore[arg-type]
        acme = _FakeAcme(store, clock, account_url=client_account_url)
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        summary = await loop.run_once()
        assert summary.orders_created == 1
        assert len(acme.create_order_calls) == 1
        assert acme.create_order_calls[0][1] is None

        async with store.read() as session:
            bucket = (
                await session.execute(
                    select(RateLimitBucket).where(
                        RateLimitBucket.request_id == "req-new"
                    )
                )
            ).scalar_one()
            assert bucket.ari_exempt is False


async def test_crash_recovery_stale_ari_bucket_and_non_ari_bucket_reuse(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    gate = RateLimitGate(max_certificates=5, window=timedelta(days=7))
    identifiers = ("example.com", "*.example.com")

    # Scenario A: crash after ARI slot claimed (attempted_at set, unlinked ari_exempt=True bucket).
    (tmp_path / "ari").mkdir()
    async with await _init_store(tmp_path / "ari") as store:
        _, old_cert_id = await _seed_ari_predecessor(
            store, now=now, ari_replace_attempted_at=now - timedelta(seconds=30)
        )
        async with store.write() as session:
            stale_bucket = await gate.check_and_reserve(
                session,
                identifiers,
                "production",
                is_ari_replace=True,
                request_id="req-new",
                replaces_cert_id=old_cert_id,
                now=now - timedelta(seconds=30),
            )
            stale_id = stale_bucket.id

        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(
            store, acme, solver, rate_limit_gate=gate, caa_resolver=_allow_caa, clock=clock
        )

        summary = await loop.run_once()
        assert summary.orders_created == 1
        assert acme.create_order_calls == [(identifiers, None)]

        async with store.read() as session:
            assert await session.get(RateLimitBucket, stale_id) is None
            buckets = list(
                (await session.execute(select(RateLimitBucket))).scalars().all()
            )
            assert len(buckets) == 1
            assert buckets[0].ari_exempt is False
            assert buckets[0].request_id == "req-new"
            assert buckets[0].order_id is not None

    # Scenario B: crash after non-ARI slot claimed (unlinked ari_exempt=False bucket).
    (tmp_path / "non_ari").mkdir()
    async with await _init_store(tmp_path / "non_ari") as store:
        await _seed_instance(store, now=now, identifiers=identifiers, request_id="req-1")
        await _fill_non_ari_quota(
            store, gate, identifiers=identifiers, ca_environment="production", now=now, count=4
        )
        async with store.write() as session:
            existing_bucket = await gate.check_and_reserve(
                session,
                identifiers,
                "production",
                is_ari_replace=False,
                request_id="req-1",
                now=now - timedelta(seconds=10),
            )
            existing_id = existing_bucket.id

        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(
            store, acme, solver, rate_limit_gate=gate, caa_resolver=_allow_caa, clock=clock
        )

        summary = await loop.run_once()
        assert summary.orders_created == 1
        assert summary.rate_limited == 0

        async with store.read() as session:
            buckets = list(
                (await session.execute(select(RateLimitBucket))).scalars().all()
            )
            assert len(buckets) == 5
            reused = await session.get(RateLimitBucket, existing_id)
            assert reused is not None
            assert reused.order_id is not None
            assert reused.request_id == "req-1"


async def test_create_order_backoff_retry_after_and_attempted_clearing(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)

    async with await _init_store(tmp_path) as store:
        cert_row_id, old_cert_id = await _seed_ari_predecessor(store, now=now)
        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store, propagate=True)

        with pytest.raises(ValueError):
            IssuanceLoop(
                store,
                acme,
                solver,
                create_order_backoff_base_seconds=10.0,
                create_order_backoff_max_seconds=5.0,
            )

        loop = IssuanceLoop(
            store,
            acme,
            solver,
            caa_resolver=_allow_caa,
            create_order_backoff_base_seconds=5.0,
            create_order_backoff_max_seconds=15.0,
            clock=clock,
        )

        # Attempt 1: 429 with Retry-After=30 clears ari_replace_attempted_at and waits 30s.
        acme.create_order_errors.append(
            AcmeRateLimitError(
                "rate limited",
                status_code=429,
                error_type="urn:ietf:params:acme:error:rateLimited",
                retry_after_seconds=30.0,
            )
        )
        t1 = await loop.run_once()
        assert t1.failed == 1
        assert len(acme.create_order_calls) == 1
        async with store.read() as session:
            cert = await session.get(IssuedCert, cert_row_id)
            assert cert is not None
            assert cert.ari_replace_attempted_at is None

        # Before 30s elapses, retry is skipped.
        clock.advance(timedelta(seconds=29))
        skipped = await loop.run_once()
        assert skipped.failed == 0
        assert len(acme.create_order_calls) == 1

        # Attempt 2 at +30s: badNonce also clears ari_replace_attempted_at; exp backoff = 10s.
        clock.advance(timedelta(seconds=1))
        acme.create_order_errors.append(
            AcmeBadNonceError(
                "bad nonce",
                status_code=400,
                error_type="urn:ietf:params:acme:error:badNonce",
            )
        )
        t2 = await loop.run_once()
        assert t2.failed == 1
        assert acme.create_order_calls[-1][1] == old_cert_id
        async with store.read() as session:
            cert = await session.get(IssuedCert, cert_row_id)
            assert cert is not None
            assert cert.ari_replace_attempted_at is None

        # Attempt 3 at +10s: transport error keeps ari_replace_attempted_at set; exp backoff capped at 15s.
        clock.advance(timedelta(seconds=9))
        assert (await loop.run_once()).failed == 0
        assert len(acme.create_order_calls) == 2

        clock.advance(timedelta(seconds=1))
        acme.create_order_errors.append(AcmeTransportError("connection reset"))
        t3 = await loop.run_once()
        assert t3.failed == 1
        assert acme.create_order_calls[-1][1] == old_cert_id
        async with store.read() as session:
            cert = await session.get(IssuedCert, cert_row_id)
            assert cert is not None
            assert cert.ari_replace_attempted_at == clock.current

        # Attempt 4 skipped at +14s, then bypassed immediately with operator_override and succeeds.
        clock.advance(timedelta(seconds=14))
        assert len(acme.create_order_calls) == 3
        assert (await loop.run_once()).failed == 0
        assert len(acme.create_order_calls) == 3

        override_ok = await loop.run_once(override_request_ids=("req-new",))
        assert override_ok.orders_created == 1
        assert override_ok.certs_issued == 1
        assert acme.create_order_calls[-1][1] is None
        assert "req-new" not in loop._create_order_backoff

        async with store.read() as session:
            failed_logs = list(
                (
                    await session.execute(
                        select(AuditLog)
                        .where(AuditLog.event_type == "order_create_failed")
                        .order_by(AuditLog.created_at.asc())
                    )
                )
                .scalars()
                .all()
            )
            assert [log.detail_json["backoff_seconds"] for log in failed_logs] == [
                30.0,
                10.0,
                15.0,
            ]
            assert [log.detail_json["status_code"] for log in failed_logs] == [
                429,
                400,
                None,
            ]

    # Also verify 5xx serverInternal keeps ari_replace_attempted_at set.
    (tmp_path / "srv500").mkdir()
    async with await _init_store(tmp_path / "srv500") as store:
        cert_row_id, _ = await _seed_ari_predecessor(store, now=now)
        acme = _FakeAcme(store, clock)
        acme.create_order_errors.append(
            AcmeError(
                "server error",
                status_code=500,
                error_type="urn:ietf:params:acme:error:serverInternal",
            )
        )
        solver = _FakeSolver(store)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)
        assert (await loop.run_once()).failed == 1
        async with store.read() as session:
            cert = await session.get(IssuedCert, cert_row_id)
            assert cert is not None
            assert cert.ari_replace_attempted_at == clock.current


@pytest.mark.parametrize("retry_after", [1798144552000.0, float("inf")])
async def test_create_order_backoff_overflow_retry_after_releases_bucket_and_caps(
    tmp_path: Path,
    retry_after: float,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now)
        acme = _FakeAcme(store, clock)
        acme.create_order_errors.append(
            AcmeRateLimitError(
                "rate limited",
                status_code=429,
                error_type="urn:ietf:params:acme:error:rateLimited",
                retry_after_seconds=retry_after,
            )
        )
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(
            store,
            acme,
            solver,
            caa_resolver=_allow_caa,
            create_order_backoff_base_seconds=5.0,
            create_order_backoff_max_seconds=120.0,
            clock=clock,
        )

        summary = await loop.run_once()
        assert summary.failed == 1

        async with store.read() as session:
            buckets = list(
                (await session.execute(select(RateLimitBucket))).scalars().all()
            )
            assert buckets == []
            logs = list(
                (
                    await session.execute(
                        select(AuditLog).where(
                            AuditLog.event_type == "order_create_failed"
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(logs) == 1
            assert logs[0].detail_json["backoff_seconds"] == 120.0
            assert (
                logs[0].detail_json["next_retry_at"]
                == (now + timedelta(seconds=120.0)).isoformat()
            )

        clock.advance(timedelta(seconds=119))
        assert (await loop.run_once()).orders_created == 0
        clock.advance(timedelta(seconds=1))
        assert (await loop.run_once()).orders_created == 1


async def test_create_order_backoff_respects_large_finite_retry_after(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now)
        acme = _FakeAcme(store, clock)
        acme.create_order_errors.append(
            AcmeRateLimitError(
                "rate limited",
                status_code=429,
                error_type="urn:ietf:params:acme:error:rateLimited",
                retry_after_seconds=3600.0,
            )
        )
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(
            store,
            acme,
            solver,
            caa_resolver=_allow_caa,
            create_order_backoff_base_seconds=5.0,
            create_order_backoff_max_seconds=120.0,
            clock=clock,
        )

        summary = await loop.run_once()
        assert summary.failed == 1

        async with store.read() as session:
            buckets = list(
                (await session.execute(select(RateLimitBucket))).scalars().all()
            )
            assert buckets == []
            logs = list(
                (
                    await session.execute(
                        select(AuditLog).where(
                            AuditLog.event_type == "order_create_failed"
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(logs) == 1
            assert logs[0].detail_json["backoff_seconds"] == 3600.0
            assert (
                logs[0].detail_json["next_retry_at"]
                == (now + timedelta(seconds=3600.0)).isoformat()
            )

        clock.advance(timedelta(seconds=3599))
        assert (await loop.run_once()).orders_created == 0
        clock.advance(timedelta(seconds=1))
        assert (await loop.run_once()).orders_created == 1


async def test_rejected_identifier_mentioning_replacement_does_not_fallback(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        cert_row_id, old_cert_id = await _seed_ari_predecessor(store, now=now)
        acme = _FakeAcme(store, clock)
        acme.create_order_errors.append(
            AcmeError(
                "rejected identifier",
                status_code=400,
                error_type="urn:ietf:params:acme:error:rejectedIdentifier",
                detail="Domain replacement.example.com is not allowed",
            )
        )
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        summary = await loop.run_once()
        assert summary.failed == 1
        assert [replaces for _, replaces in acme.create_order_calls] == [old_cert_id]

        async with store.read() as session:
            old_cert = await session.get(IssuedCert, cert_row_id)
            assert old_cert is not None
            assert old_cert.ari_replace_rejected_at is None
            failed_logs = list(
                (
                    await session.execute(
                        select(AuditLog).where(
                            AuditLog.event_type == "order_create_failed"
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(failed_logs) == 1
            assert failed_logs[0].detail_json["replaces_rejected"] is False


async def test_rate_limit_subproblem_mentioning_replacement_does_not_fallback(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        cert_row_id, old_cert_id = await _seed_ari_predecessor(store, now=now)
        acme = _FakeAcme(store, clock)
        acme.create_order_errors.append(
            AcmeRateLimitError(
                "rate limited",
                status_code=429,
                error_type="urn:ietf:params:acme:error:rateLimited",
                detail="too many requests",
                retry_after_seconds=30.0,
                subproblems=(
                    AcmeSubproblem(
                        error_type="urn:ietf:params:acme:error:rateLimited",
                        detail="replacement quota exceeded",
                        identifier="example.com",
                    ),
                ),
            )
        )
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        summary = await loop.run_once()
        assert summary.failed == 1
        assert [replaces for _, replaces in acme.create_order_calls] == [old_cert_id]
        assert "req-new" in loop._create_order_backoff

        async with store.read() as session:
            old_cert = await session.get(IssuedCert, cert_row_id)
            assert old_cert is not None
            assert old_cert.ari_replace_rejected_at is None
            assert old_cert.ari_replace_attempted_at is None
            failed_logs = list(
                (
                    await session.execute(
                        select(AuditLog).where(
                            AuditLog.event_type == "order_create_failed"
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(failed_logs) == 1
            assert failed_logs[0].detail_json["replaces_rejected"] is False
            assert failed_logs[0].detail_json["backoff_seconds"] == 30.0


async def test_ari_replacement_prefers_higher_generation_over_random_id_on_tied_created_at(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    identifiers = ("example.com", "*.example.com")
    async with await _init_store(tmp_path) as store:
        await _seed_instance(
            store,
            now=now,
            identifiers=identifiers,
            request_id="req-gen1",
            generation=1,
        )
        gen1_pem = _make_leaf_cert_pem(
            identifiers,
            serial_number=3001,
            not_before=now - timedelta(days=30),
            not_after=now + timedelta(days=60),
        )
        gen2_pem = _make_leaf_cert_pem(
            identifiers,
            serial_number=3002,
            not_before=now - timedelta(days=30),
            not_after=now + timedelta(days=60),
        )
        gen2_cert_id = compute_cert_id(gen2_pem)
        async with store.write() as session:
            session.add(
                Order(
                    id="order-gen1",
                    request_id="req-gen1",
                    order_url="https://acme.test/order/gen1",
                    status="valid",
                    replaces_cert_id=None,
                    expires_at=now + timedelta(days=7),
                    certificate_chain_pem=gen1_pem,
                    created_at=now,
                )
            )
            await session.flush()
            session.add(
                IssuedCert(
                    id="f" * 32,
                    instance_id="inst-1",
                    order_id="order-gen1",
                    cert_id=compute_cert_id(gen1_pem),
                    leaf_fingerprint_sha256="1" * 64,
                    not_after=now + timedelta(days=60),
                    fullchain_pem=gen1_pem,
                    ari_window_start=now - timedelta(minutes=5),
                    ari_window_end=now + timedelta(days=2),
                    ca_environment="production",
                    account_url="https://acme.test/acct/1",
                    created_at=now,
                )
            )
            session.add(
                CertificateRequest(
                    id="req-gen2",
                    instance_id="inst-1",
                    generation=2,
                    csr_pem=_make_csr_pem(identifiers),
                    public_key_spki_sha256="2" * 64,
                    submitted_by_agent_id="agent-1",
                    created_at=now,
                )
            )
            await session.flush()
            session.add(
                Order(
                    id="order-gen2",
                    request_id="req-gen2",
                    order_url="https://acme.test/order/gen2",
                    status="valid",
                    replaces_cert_id=None,
                    expires_at=now + timedelta(days=7),
                    certificate_chain_pem=gen2_pem,
                    created_at=now,
                )
            )
            await session.flush()
            session.add(
                IssuedCert(
                    id="0" * 32,
                    instance_id="inst-1",
                    order_id="order-gen2",
                    cert_id=gen2_cert_id,
                    leaf_fingerprint_sha256="3" * 64,
                    not_after=now + timedelta(days=60),
                    fullchain_pem=gen2_pem,
                    ari_window_start=now - timedelta(minutes=5),
                    ari_window_end=now + timedelta(days=2),
                    ca_environment="production",
                    account_url="https://acme.test/acct/1",
                    created_at=now,
                )
            )
            instance = await session.get(ServerCertificateInstance, "inst-1")
            assert instance is not None
            instance.desired_generation = 3
            session.add(
                CertificateRequest(
                    id="req-gen3",
                    instance_id="inst-1",
                    generation=3,
                    csr_pem=_make_csr_pem(identifiers),
                    public_key_spki_sha256="4" * 64,
                    submitted_by_agent_id="agent-1",
                    created_at=now,
                )
            )

        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        summary = await loop.run_once()
        assert summary.orders_created == 1
        assert [replaces for _, replaces in acme.create_order_calls] == [gen2_cert_id]


async def test_caa_preflight_uses_acme_account_url_when_expected_account_uri_omitted(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now, caa_check_enabled=True)
        acme = _FakeAcme(store, clock, account_url="https://acme.test/acct/1")
        solver = _FakeSolver(store, propagate=True)

        async def caa_resolver(_domain: str) -> CaaQueryResponse:
            return CaaQueryResponse(
                records=(
                    (0, "issue", "letsencrypt.org; accounturi=https://acme.test/acct/1"),
                    (
                        0,
                        "issuewild",
                        "letsencrypt.org; accounturi=https://acme.test/acct/1",
                    ),
                ),
                dnssec_authenticated=True,
            )

        loop = IssuanceLoop(
            store,
            acme,
            solver,
            caa_resolver=caa_resolver,
            clock=clock,
        )

        summary = await loop.run_once()
        assert summary.caa_blocked == 0
        assert summary.orders_created == 1


async def test_cleanup_failure_retries_mid_order_and_post_issuance(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(
            store,
            now=now,
            identifiers=("example.com", "*.example.com"),
        )
        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store, propagate=True)
        propagated_values: set[str] = set()

        async def selective_verify(record_name: str, record_value: str) -> bool:
            solver._assert_unlocked()
            solver.verified.append((record_name, record_value))
            return record_value in propagated_values

        solver.verify_propagation = selective_verify  # type: ignore[method-assign]
        solver.fail_cleanup = True

        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        # Tick 1: first challenge propagates and validates; second stays pending; cleanup fails.
        propagated_values.add("val-1-0")
        tick1 = await loop.run_once()
        assert tick1.orders_created == 1
        assert tick1.waiting_dns == 1
        assert len(solver.cleaned) == 0
        assert len(solver.records) == 2

        async with store.read() as session:
            fail_logs = list(
                (
                    await session.execute(
                        select(AuditLog).where(
                            AuditLog.event_type == "dns_cleanup_failed"
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(fail_logs) == 1

        # Tick 2: cleanup succeeds mid-order while second challenge is still waiting on DNS.
        solver.fail_cleanup = False
        clock.advance(timedelta(seconds=5))
        tick2 = await loop.run_once()
        assert tick2.waiting_dns == 1
        assert len(solver.cleaned) == 1
        assert solver.cleaned[0].record_value == "val-1-0"
        assert len(solver.records) == 1

        async with store.read() as session:
            ch1 = (
                await session.execute(
                    select(Challenge).where(Challenge.identifier == "example.com")
                )
            ).scalar_one()
            assert ch1.dns_zone_id is None
            assert ch1.dns_record_id is None

        # Tick 3: second challenge propagates and cert issues, but cleanup fails post-issuance.
        propagated_values.add("val-1-1")
        solver.fail_cleanup = True
        clock.advance(timedelta(seconds=5))
        tick3 = await loop.run_once()
        assert tick3.certs_issued == 1
        assert len(solver.cleaned) == 1
        assert len(solver.records) == 1

        async with store.read() as session:
            ch2 = (
                await session.execute(
                    select(Challenge).where(Challenge.identifier == "*.example.com")
                )
            ).scalar_one()
            assert ch2.dns_zone_id == "zone-1"
            assert ch2.dns_record_id is not None

        # Tick 4: post-issuance retry cleans up the persisted record ref even with no open target.
        solver.fail_cleanup = False
        clock.advance(timedelta(seconds=5))
        tick4 = await loop.run_once()
        assert tick4.processed_requests == 0
        assert len(solver.cleaned) == 2
        assert solver.records == {}

        async with store.read() as session:
            ch_rows = list((await session.execute(select(Challenge))).scalars().all())
            assert all(ch.dns_zone_id is None and ch.dns_record_id is None for ch in ch_rows)


async def test_restart_while_processing_cleans_persisted_dns_ref_on_valid_order(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now, identifiers=("example.com",))
        acme = _FakeAcme(store, clock)
        acme.auto_ready_on_submit = False
        solver = _FakeSolver(store, propagate=True)
        loop1 = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        tick1 = await loop1.run_once()
        assert tick1.orders_created == 1
        assert tick1.waiting_ca == 1
        assert len(solver.records) == 1
        assert solver.cleaned == []

        # CA transitions challenge and order to valid while controller is down.
        state = next(iter(acme.orders.values()))
        state.challenges["example.com"]["status"] = "valid"
        state.challenges["example.com"]["authorization_status"] = "valid"
        cert_url = f"{state.order_url}/cert"
        acme.certs[cert_url] = _make_leaf_cert_pem(
            ("example.com",),
            serial_number=4001,
            not_before=now - timedelta(minutes=5),
            not_after=now + timedelta(days=90),
        )
        state.certificate_url = cert_url
        state.status = "valid"

        # Restart with a fresh IssuanceLoop (empty _active_dns_refs).
        loop2 = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)
        clock.advance(timedelta(seconds=5))
        tick2 = await loop2.run_once()
        assert tick2.certs_issued == 1
        assert len(solver.cleaned) == 1
        assert solver.records == {}

        async with store.read() as session:
            ch = (await session.execute(select(Challenge))).scalar_one()
            assert ch.dns_zone_id is None
            assert ch.dns_record_id is None


async def test_issuance_bumps_deployment_epoch_idempotently_and_across_renewals(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now, identifiers=("example.com",))
        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        tick1 = await loop.run_once()
        assert tick1.certs_issued == 1

        async with store.read() as session:
            inst = await session.get(ServerCertificateInstance, "inst-1")
            assert inst is not None
            assert inst.deployment_epoch == 1
            logs = list(
                (
                    await session.execute(
                        select(AuditLog).where(
                            AuditLog.event_type == "certificate_issued"
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(logs) == 1
            assert logs[0].detail_json["deployment_epoch"] == 1

        # Re-running the loop must not bump deployment_epoch again for gen 1.
        tick2 = await loop.run_once()
        assert tick2.certs_issued == 0
        async with store.read() as session:
            inst = await session.get(ServerCertificateInstance, "inst-1")
            assert inst is not None
            assert inst.deployment_epoch == 1

        # Simulate manual retry (epoch 1 -> 2), then renewal (gen 1 -> 2).
        async with store.write() as session:
            inst = await session.get(ServerCertificateInstance, "inst-1")
            assert inst is not None
            inst.deployment_epoch = 2
            inst.desired_generation = 2
            session.add(
                CertificateRequest(
                    id="req-2",
                    instance_id="inst-1",
                    generation=2,
                    csr_pem=_make_csr_pem(("example.com",)),
                    public_key_spki_sha256="c" * 64,
                    submitted_by_agent_id="agent-1",
                    created_at=now + timedelta(minutes=1),
                )
            )

        clock.advance(timedelta(minutes=2))
        tick3 = await loop.run_once()
        assert tick3.certs_issued == 1

        async with store.read() as session:
            inst = await session.get(ServerCertificateInstance, "inst-1")
            assert inst is not None
            assert inst.deployment_epoch == 3
            logs = list(
                (
                    await session.execute(
                        select(AuditLog)
                        .where(AuditLog.event_type == "certificate_issued")
                        .order_by(AuditLog.created_at.asc())
                    )
                )
                .scalars()
                .all()
            )
            assert [log.detail_json["deployment_epoch"] for log in logs] == [1, 3]


async def test_issuance_stale_generation_does_not_bump_deployment_epoch(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now, identifiers=("example.com",))
        acme = _FakeAcme(store, clock)
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        cert_pem = _make_leaf_cert_pem(
            ("example.com",),
            serial_number=501,
            not_before=now - timedelta(minutes=5),
            not_after=now + timedelta(days=90),
        )
        order1_url = "https://acme.test/orders/gen1"
        cert1_url = "https://acme.test/certs/gen1"
        st1 = _FakeOrderState(
            order1_url,
            ("example.com",),
            replaces_cert_id=None,
            expires_at=now + timedelta(days=7),
        )
        st1.status = "valid"
        st1.certificate_url = cert1_url
        acme.orders[order1_url] = st1
        acme.certs[cert1_url] = cert_pem

        async with store.write() as session:
            req1 = (await session.execute(select(CertificateRequest))).scalar_one()
            session.add(
                Order(
                    id="ord-gen1",
                    request_id=req1.id,
                    order_url=order1_url,
                    status="valid",
                    created_at=now,
                )
            )

        real_download = acme.download_certificate

        async def _download_with_gen2_race(certificate_url: str) -> str:
            pem = await real_download(certificate_url)
            async with store.write() as session:
                session.add(
                    CertificateRequest(
                        id="req-gen2",
                        instance_id="inst-1",
                        generation=2,
                        csr_pem=_make_csr_pem(("example.com",)),
                        public_key_spki_sha256="d" * 64,
                        submitted_by_agent_id="agent-1",
                        created_at=now + timedelta(seconds=10),
                    )
                )
                await session.flush()
                session.add(
                    Order(
                        id="ord-gen2",
                        request_id="req-gen2",
                        order_url="https://acme.test/orders/gen2",
                        status="valid",
                        certificate_chain_pem=cert_pem,
                        created_at=now + timedelta(seconds=10),
                    )
                )
                await session.flush()
                session.add(
                    IssuedCert(
                        id="ic-gen2",
                        instance_id="inst-1",
                        order_id="ord-gen2",
                        cert_id="aki.gen2",
                        leaf_fingerprint_sha256="e" * 64,
                        not_after=now + timedelta(days=90),
                        fullchain_pem=cert_pem,
                        ca_environment="staging",
                        created_at=now + timedelta(seconds=10),
                    )
                )
                inst = await session.get(ServerCertificateInstance, "inst-1")
                assert inst is not None
                inst.desired_generation = 2
                inst.observed_generation = 2
                inst.deployment_epoch = 1
                inst.last_attempted_epoch = 1
            return pem

        acme.download_certificate = _download_with_gen2_race  # type: ignore[method-assign]

        tick = await loop.run_once()
        assert tick.certs_issued == 1
        async with store.read() as session:
            inst = await session.get(ServerCertificateInstance, "inst-1")
            assert inst is not None
            assert inst.deployment_epoch == 1


async def test_persisted_rate_limit_override_and_set_solver(tmp_path: Path) -> None:
    from certguard.controller.acme.ratelimit import compute_identifiers_hash

    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now, identifiers=("example.com",))
        async with store.write() as session:
            ident_hash = compute_identifiers_hash(("example.com",))
            for idx in range(5):
                session.add(
                    RateLimitBucket(
                        id=f"rl-{idx}",
                        identifiers_hash=ident_hash,
                        ca_environment="production",
                        issued_at=now - timedelta(days=1, minutes=idx),
                        ari_exempt=False,
                        operator_override=False,
                    )
                )

        acme = _FakeAcme(store, clock)
        solver1 = _FakeSolver(store, propagate=True)
        solver2 = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(store, acme, solver1, caa_resolver=_allow_caa, clock=clock)

        blocked = await loop.run_once()
        assert blocked.rate_limited == 1
        assert blocked.orders_created == 0

        async with store.write() as session:
            req = (await session.execute(select(CertificateRequest))).scalar_one()
            req.rate_limit_override_granted_at = now
            req.rate_limit_override_actor = "operator:dashboard"

        loop.set_solver(solver2)
        unblocked = await loop.run_once()
        assert unblocked.rate_limited == 0
        assert unblocked.orders_created == 1
        assert len(solver1.presented) == 0
        assert len(solver2.presented) == 1
        async with store.read() as session:
            buckets = list((await session.execute(select(RateLimitBucket))).scalars().all())
            assert any(b.operator_override is True and b.order_id is not None for b in buckets)


async def test_persisted_rate_limit_override_honors_retry_after_backoff(tmp_path: Path) -> None:
    now = datetime(2026, 12, 25, 10, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now, identifiers=("example.com",))
        async with store.write() as session:
            req = (await session.execute(select(CertificateRequest))).scalar_one()
            req.rate_limit_override_granted_at = now
            req.rate_limit_override_actor = "controller:operator"

        call_times: list[datetime] = []

        class _RateLimitedAcme(_FakeAcme):
            async def create_order(self, identifiers, *, replaces_cert_id=None):  # type: ignore[no-untyped-def]
                call_times.append(clock.current)
                raise AcmeRateLimitError(
                    "rateLimited",
                    status_code=429,
                    retry_after_seconds=3600.0,
                )

        acme = _RateLimitedAcme(store, clock)
        solver = _FakeSolver(store, propagate=True)
        loop = IssuanceLoop(store, acme, solver, caa_resolver=_allow_caa, clock=clock)

        await loop.run_once()
        clock.advance(timedelta(seconds=5))
        await loop.run_once()
        clock.advance(timedelta(seconds=5))
        await loop.run_once()

        assert len(call_times) == 1


async def test_dns_cleanup_failed_emits_on_failure_callback(tmp_path: Path) -> None:
    now = datetime(2026, 12, 25, 10, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    failures: list[str] = []

    async def _on_failure(event_type: str, _summary: str, _detail: dict[str, object]) -> None:
        failures.append(event_type)

    async with await _init_store(tmp_path) as store:
        await _seed_instance(store, now=now, identifiers=("cleanup.example.com",))
        async with store.write() as session:
            session.add(
                Order(
                    id="ord-c",
                    request_id="req-1",
                    order_url="https://acme.test/order/c",
                    status="invalid",
                    created_at=now,
                )
            )
            await session.flush()
            session.add(
                Challenge(
                    id="ch-c",
                    order_id="ord-c",
                    identifier="cleanup.example.com",
                    challenge_type="dns-01",
                    token="tok-c",
                    dns_record_name="verify.example.net",
                    dns_record_value="txt-val",
                    dns_zone_id="z1",
                    dns_record_id="r1",
                    status="invalid",
                    created_at=now,
                )
            )

        class _FailingCleanupSolver(_FakeSolver):
            async def cleanup(self, ref: DnsRecordRef) -> None:
                raise DnsApiError("cloudflare 500")

        acme = _FakeAcme(store, clock)
        solver = _FailingCleanupSolver(store, propagate=True)
        loop = IssuanceLoop(
            store,
            acme,
            solver,
            caa_resolver=_allow_caa,
            clock=clock,
            on_failure=_on_failure,
        )
        await loop.run_once()
        assert "dns_cleanup_failed" in failures


async def test_issuance_loop_throttles_repeat_failure_webhooks_and_wraps_label_too_long(
    tmp_path: Path,
) -> None:
    from certguard.controller.acme.ratelimit import compute_identifiers_hash
    from certguard.controller.dns.cloudflare import CloudflareDnsSolver
    from certguard.controller.dns.solver import DnsSolverError

    solver_long = CloudflareDnsSolver("tok", zone_id="z1", nameservers=["127.0.0.1"])
    try:
        with pytest.raises(DnsSolverError):
            await solver_long._default_txt_lookup(f"{'a' * 70}.acme-verify.net")
    finally:
        await solver_long.aclose()

    now = datetime(2026, 12, 25, 10, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    webhook_counts: dict[str, int] = {}

    async def _on_failure(event_type: str, _summary: str, _detail: dict[str, object]) -> None:
        webhook_counts[event_type] = webhook_counts.get(event_type, 0) + 1

    async with await _init_store(tmp_path) as store:
        await _seed_instance(
            store,
            instance_id="i-clean",
            policy_id="p-clean",
            request_id="r-clean",
            now=now,
            identifiers=("clean.example.com",),
        )
        async with store.write() as session:
            for inst_id, pol_id, req_id, ident in (
                ("i-rl", "p-rl", "r-rl", "rl.example.com"),
                ("i-rec", "p-rec", "r-rec", "rec.example.com"),
            ):
                session.add(
                    CertificatePolicy(
                        id=pol_id,
                        identifiers=[ident],
                        ca_environment="production",
                        challenge_method="dns-01",
                        delegated_cname_target="_acme-challenge.auth.example.net.",
                        key_algorithm="ecdsa-p256",
                        rekey=True,
                        caa_check_enabled=True,
                        created_at=now,
                        updated_at=now,
                    )
                )
                session.add(
                    ServerCertificateInstance(
                        id=inst_id,
                        policy_id=pol_id,
                        agent_id="agent-1",
                        desired_generation=1,
                        listen_address="0.0.0.0",
                        listen_port=443,
                        sni_hostname=ident,
                        adapter="nginx",
                        created_at=now,
                        updated_at=now,
                    )
                )
                await session.flush()
                session.add(
                    CertificateRequest(
                        id=req_id,
                        instance_id=inst_id,
                        generation=1,
                        csr_pem=_make_csr_pem((ident,)),
                        public_key_spki_sha256="b" * 64,
                        submitted_by_agent_id="agent-1",
                        created_at=now,
                    )
                )
        async with store.write() as session:
            session.add(
                Order(
                    id="ord-clean",
                    request_id="r-clean",
                    order_url="https://acme.test/order/clean",
                    status="invalid",
                    created_at=now,
                )
            )
            await session.flush()
            session.add(
                Challenge(
                    id="ch-clean",
                    order_id="ord-clean",
                    identifier="clean.example.com",
                    challenge_type="dns-01",
                    token="tok-clean",
                    dns_record_name="verify.example.net",
                    dns_record_value="txt-val",
                    dns_zone_id="z1",
                    dns_record_id="r1",
                    status="invalid",
                    created_at=now,
                )
            )
            rl_hash = compute_identifiers_hash(("rl.example.com",))
            for idx in range(5):
                session.add(
                    RateLimitBucket(
                        id=f"rl-b-{idx}",
                        identifiers_hash=rl_hash,
                        ca_environment="production",
                        issued_at=now - timedelta(hours=idx + 1),
                        order_id=None,
                        request_id=None,
                    )
                )
            session.add(
                Order(
                    id="ord-rec",
                    request_id="r-rec",
                    order_url="https://acme.test/order/rec",
                    status="pending",
                    created_at=now,
                )
            )

        class _FlakySolver(_FakeSolver):
            async def present(self, record_name: str, record_value: str) -> DnsRecordRef:
                raise DnsApiError("403 Invalid token")

            async def cleanup(self, ref: DnsRecordRef) -> None:
                raise DnsApiError("cloudflare 500")

        acme = _FakeAcme(store, clock)
        acme.orders["https://acme.test/order/rec"] = _FakeOrderState(
            "https://acme.test/order/rec",
            ("rec.example.com",),
            replaces_cert_id=None,
            expires_at=now + timedelta(days=7),
        )
        solver = _FlakySolver(store, propagate=False)
        loop = IssuanceLoop(
            store,
            acme,
            solver,
            caa_resolver=_allow_caa,
            clock=clock,
            on_failure=_on_failure,
        )
        for _ in range(3):
            await loop.run_once()
            clock.advance(timedelta(seconds=5))

        assert webhook_counts == {
            "dns_cleanup_failed": 1,
            "order_invalid": 1,
            "rate_limit_blocked": 1,
            "reconciliation_failed": 1,
        }


