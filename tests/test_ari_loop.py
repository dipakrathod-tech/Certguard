from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import select

from certguard.controller.acme.ari import AriClient, compute_cert_id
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
from certguard.controller.loops import AriLoop

DIRECTORY_URL = "https://acme.test/directory"
RENEWAL_INFO_URL = "https://acme.test/renewal-info"


class _MutableClock:
    def __init__(self, current: datetime) -> None:
        self.current = current

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


def _make_cert_pem(serial_number: int, now: datetime) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(serial_number)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(
            x509.AuthorityKeyIdentifier(
                key_identifier=b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11",
                authority_cert_issuer=None,
                authority_cert_serial_number=None,
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


async def _init_store(tmp_path: Path) -> Store:
    tmp_path.mkdir(parents=True, exist_ok=True)
    db_path = tmp_path / "ari.sqlite3"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return store


async def _seed_issued_cert(
    store: Store,
    *,
    now: datetime,
    serial_number: int = 1001,
    generation: int = 1,
    desired_generation: int = 1,
    cert_row_id: str = "cert-row-1",
    order_id: str = "order-1",
    request_id: str = "req-1",
    create_instance: bool = True,
    ari_window_start: datetime | None = None,
    ari_window_end: datetime | None = None,
    ari_next_check_at: datetime | None = None,
) -> str:
    pem = _make_cert_pem(serial_number, now)
    cert_id = compute_cert_id(pem)
    async with store.write() as session:
        if create_instance:
            session.add(
                CertificatePolicy(
                    id="pol-1",
                    identifiers=["example.com"],
                    ca_environment="production",
                    challenge_method="dns-01",
                    delegated_cname_target="_acme-challenge.auth.example.net",
                    key_algorithm="ecdsa-p256",
                    rekey=True,
                    caa_check_enabled=True,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                Agent(
                    id="agent-1",
                    hostname="edge-1.example.com",
                    mtls_fingerprint="f" * 64,
                    cert_not_after=now + timedelta(days=365),
                    supported_adapters=["nginx"],
                    created_at=now,
                )
            )
            session.add(
                ServerCertificateInstance(
                    id="inst-1",
                    policy_id="pol-1",
                    agent_id="agent-1",
                    desired_generation=desired_generation,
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
                instance_id="inst-1",
                generation=generation,
                csr_pem="unused-csr",
                public_key_spki_sha256="1" * 64,
                submitted_by_agent_id="agent-1",
                created_at=now,
            )
        )
        await session.flush()
        session.add(
            Order(
                id=order_id,
                request_id=request_id,
                order_url=f"https://acme.test/order/{order_id}",
                status="valid",
                replaces_cert_id=None,
                expires_at=now + timedelta(days=7),
                certificate_chain_pem=pem,
                created_at=now,
            )
        )
        await session.flush()
        session.add(
            IssuedCert(
                id=cert_row_id,
                instance_id="inst-1",
                order_id=order_id,
                cert_id=cert_id,
                leaf_fingerprint_sha256="2" * 64,
                not_after=now + timedelta(days=90),
                fullchain_pem=pem,
                ari_next_check_at=ari_next_check_at,
                ari_window_start=ari_window_start,
                ari_window_end=ari_window_end,
                created_at=now,
            )
        )
    return cert_id


async def test_polls_due_cert_persists_fields_and_respects_next_check(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    window_start = now + timedelta(days=10)
    window_end = now + timedelta(days=12)
    explanation = "https://ca.example/notices/maintenance"
    ari_requests: list[str] = []

    async with await _init_store(tmp_path) as store:
        cert_id = await _seed_issued_cert(store, now=now)

        def handler(request: httpx.Request) -> httpx.Response:
            assert not store._write_lock.locked()
            assert not store._in_write.get()
            if str(request.url) == DIRECTORY_URL:
                return httpx.Response(200, json={"renewalInfo": RENEWAL_INFO_URL})
            ari_requests.append(str(request.url))
            return httpx.Response(
                200,
                headers={"Retry-After": "3600"},
                json={
                    "suggestedWindow": {
                        "start": window_start.isoformat(),
                        "end": window_end.isoformat(),
                    },
                    "explanationURL": explanation,
                },
            )

        async with AriClient(
            transport=httpx.MockTransport(handler),
            clock=clock,
            rng=random.Random(42),
        ) as ari_client:
            loop = AriLoop(
                store,
                ari_client,
                DIRECTORY_URL,
                clock=clock,
                rng=random.Random(42),
            )

            first = await loop.run_once()
            assert first.polled == 1
            assert first.renewals_triggered == 0
            assert first.failed == 0
            assert ari_requests == [f"{RENEWAL_INFO_URL}/{cert_id}"]

            async with store.read() as session:
                cert = await session.get(IssuedCert, "cert-row-1")
                assert cert is not None
                assert cert.ari_window_start == window_start
                assert cert.ari_window_end == window_end
                assert cert.ari_retry_after == now + timedelta(seconds=3600)
                assert cert.ari_next_check_at == now + timedelta(seconds=3600)
                assert cert.ari_explanation_url == explanation

                events = [
                    row.event_type
                    for row in (await session.execute(select(AuditLog))).scalars().all()
                ]
                assert events == ["ari_poll_succeeded"]

            # Before ari_next_check_at, polling is skipped.
            clock.advance(timedelta(seconds=3599))
            second = await loop.run_once()
            assert second.polled == 0
            assert len(ari_requests) == 1

            # At ari_next_check_at, polling resumes.
            clock.advance(timedelta(seconds=1))
            third = await loop.run_once()
            assert third.polled == 1
            assert len(ari_requests) == 2


async def test_triggers_renewal_once_idempotently_and_notifies_unlocked(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    window_start = now + timedelta(minutes=10)
    window_end = now + timedelta(minutes=20)
    callbacks: list[str] = []

    async with await _init_store(tmp_path) as store:
        await _seed_issued_cert(store, now=now)

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == DIRECTORY_URL:
                return httpx.Response(200, json={"renewalInfo": RENEWAL_INFO_URL})
            return httpx.Response(
                200,
                headers={"Retry-After": "86400"},
                json={
                    "suggestedWindow": {
                        "start": window_start.isoformat(),
                        "end": window_end.isoformat(),
                    }
                },
            )

        async def on_state_change(agent_id: str) -> None:
            assert not store._write_lock.locked()
            assert not store._in_write.get()
            async with store.write() as session:
                assert session.is_active
            callbacks.append(agent_id)

        async with AriClient(
            transport=httpx.MockTransport(handler),
            clock=clock,
            rng=random.Random(7),
        ) as ari_client:
            loop = AriLoop(
                store,
                ari_client,
                DIRECTORY_URL,
                clock=clock,
                rng=random.Random(7),
                on_state_change=on_state_change,
            )

            initial = await loop.run_once()
            assert initial.polled == 1
            assert initial.renewals_triggered == 0
            assert callbacks == []

            # Advance into window end so selected renewal time is definitely reached.
            clock.advance(timedelta(minutes=20))
            triggered = await loop.run_once()
            assert triggered.polled == 0
            assert triggered.renewals_triggered == 1
            assert callbacks == ["agent-1"]

            # Repeated tick before new cert issues must not bump desired_generation again.
            repeat = await loop.run_once()
            assert repeat.renewals_triggered == 0
            assert callbacks == ["agent-1"]

            async with store.read() as session:
                instance = await session.get(ServerCertificateInstance, "inst-1")
                assert instance is not None
                assert instance.desired_generation == 2
                logs = list(
                    (
                        await session.execute(
                            select(AuditLog).where(
                                AuditLog.event_type == "ari_renewal_triggered"
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(logs) == 1


async def test_restart_recovery_inside_window_and_past_window_end(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)

    # Case 1: inside window with empty cache (restarted AriLoop).
    async with await _init_store(tmp_path / "in_window") as store:
        window_start = now - timedelta(minutes=5)
        window_end = now + timedelta(minutes=30)
        await _seed_issued_cert(
            store,
            now=now - timedelta(days=30),
            ari_window_start=window_start,
            ari_window_end=window_end,
            ari_next_check_at=now + timedelta(hours=6),
        )

        def unused_handler(_request: httpx.Request) -> httpx.Response:
            raise AssertionError("network must not be called before ari_next_check_at")

        async with AriClient(
            transport=httpx.MockTransport(unused_handler),
            clock=clock,
        ) as ari_client:
            restarted = AriLoop(
                store,
                ari_client,
                DIRECTORY_URL,
                clock=clock,
                rng=random.Random(1),
            )
            first = await restarted.run_once()
            assert first.polled == 0

            # Advance to window_end; must have triggered by then regardless of RNG draw.
            clock.current = window_end
            second = await restarted.run_once()
            total_triggered = first.renewals_triggered + second.renewals_triggered
            assert total_triggered == 1

            async with store.read() as session:
                instance = await session.get(ServerCertificateInstance, "inst-1")
                assert instance is not None
                assert instance.desired_generation == 2

    # Case 2: past window_end with empty cache triggers immediately.
    clock2 = _MutableClock(now)
    async with await _init_store(tmp_path / "past_end") as store:
        await _seed_issued_cert(
            store,
            now=now - timedelta(days=30),
            ari_window_start=now - timedelta(hours=2),
            ari_window_end=now - timedelta(minutes=1),
            ari_next_check_at=now + timedelta(hours=6),
        )

        async with AriClient(
            transport=httpx.MockTransport(unused_handler),
            clock=clock2,
        ) as ari_client:
            restarted = AriLoop(store, ari_client, DIRECTORY_URL, clock=clock2)
            summary = await restarted.run_once()
            assert summary.polled == 0
            assert summary.renewals_triggered == 1


async def test_skips_superseded_older_certs_and_polls_only_latest(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    polled_urls: list[str] = []

    async with await _init_store(tmp_path) as store:
        old_cert_id = await _seed_issued_cert(
            store,
            now=now - timedelta(days=30),
            serial_number=1001,
            generation=1,
            desired_generation=2,
            cert_row_id="cert-old",
            order_id="order-old",
            request_id="req-old",
            create_instance=True,
        )
        new_cert_id = await _seed_issued_cert(
            store,
            now=now,
            serial_number=1002,
            generation=2,
            desired_generation=2,
            cert_row_id="cert-new",
            order_id="order-new",
            request_id="req-new",
            create_instance=False,
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == DIRECTORY_URL:
                return httpx.Response(200, json={"renewalInfo": RENEWAL_INFO_URL})
            polled_urls.append(str(request.url))
            return httpx.Response(
                200,
                headers={"Retry-After": "3600"},
                json={
                    "suggestedWindow": {
                        "start": (now + timedelta(days=30)).isoformat(),
                        "end": (now + timedelta(days=32)).isoformat(),
                    }
                },
            )

        async with AriClient(
            transport=httpx.MockTransport(handler),
            clock=clock,
        ) as ari_client:
            loop = AriLoop(store, ari_client, DIRECTORY_URL, clock=clock)
            summary = await loop.run_once()
            assert summary.polled == 1
            assert polled_urls == [f"{RENEWAL_INFO_URL}/{new_cert_id}"]
            assert old_cert_id not in polled_urls[0]


async def test_ari_error_sets_backoff_and_logs_failure(tmp_path: Path) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    backoff = timedelta(minutes=45)

    async with await _init_store(tmp_path) as store:
        await _seed_issued_cert(store, now=now)

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == DIRECTORY_URL:
                return httpx.Response(200, json={"renewalInfo": RENEWAL_INFO_URL})
            return httpx.Response(503, text="temporarily unavailable")

        async with AriClient(
            transport=httpx.MockTransport(handler),
            clock=clock,
        ) as ari_client:
            loop = AriLoop(
                store,
                ari_client,
                DIRECTORY_URL,
                error_backoff=backoff,
                clock=clock,
            )
            summary = await loop.run_once()
            assert summary.polled == 0
            assert summary.renewals_triggered == 0
            assert summary.failed == 1

            async with store.read() as session:
                cert = await session.get(IssuedCert, "cert-row-1")
                assert cert is not None
                assert cert.ari_next_check_at == now + backoff
                logs = list(
                    (
                        await session.execute(
                            select(AuditLog).where(
                                AuditLog.event_type == "ari_poll_failed"
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(logs) == 1
                assert logs[0].detail_json["next_check_at"] == (
                    now + backoff
                ).isoformat()


async def test_prefers_higher_generation_over_random_id_when_created_at_ties(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    clock = _MutableClock(now)
    polled_urls: list[str] = []

    async with await _init_store(tmp_path) as store:
        gen1_cert_id = await _seed_issued_cert(
            store,
            now=now,
            serial_number=2001,
            generation=1,
            desired_generation=2,
            cert_row_id="f" * 32,
            order_id="order-gen1",
            request_id="req-gen1",
            create_instance=True,
        )
        gen2_cert_id = await _seed_issued_cert(
            store,
            now=now,
            serial_number=2002,
            generation=2,
            desired_generation=2,
            cert_row_id="0" * 32,
            order_id="order-gen2",
            request_id="req-gen2",
            create_instance=False,
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == DIRECTORY_URL:
                return httpx.Response(200, json={"renewalInfo": RENEWAL_INFO_URL})
            polled_urls.append(str(request.url))
            return httpx.Response(
                200,
                headers={"Retry-After": "3600"},
                json={
                    "suggestedWindow": {
                        "start": (now - timedelta(hours=2)).isoformat(),
                        "end": (now - timedelta(minutes=1)).isoformat(),
                    }
                },
            )

        async with AriClient(
            transport=httpx.MockTransport(handler),
            clock=clock,
        ) as ari_client:
            loop = AriLoop(store, ari_client, DIRECTORY_URL, clock=clock)
            summary = await loop.run_once()
            assert summary.polled == 1
            assert polled_urls == [f"{RENEWAL_INFO_URL}/{gen2_cert_id}"]
            assert gen1_cert_id not in polled_urls[0]
            assert summary.renewals_triggered == 1

            async with store.read() as session:
                instance = await session.get(ServerCertificateInstance, "inst-1")
                assert instance is not None
                assert instance.desired_generation == 3
