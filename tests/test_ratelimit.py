from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import select

from certguard.controller.acme.ratelimit import (
    DEFAULT_MAX_CERTIFICATES,
    DEFAULT_WINDOW,
    RateLimitExceededError,
    RateLimitGate,
    compute_identifiers_hash,
    normalize_identifiers,
)
from certguard.controller.db import (
    Agent,
    Base,
    CertificatePolicy,
    CertificateRequest,
    Order,
    RateLimitBucket,
    ServerCertificateInstance,
    Store,
)

BASE_TIME = datetime(2026, 12, 24, 19, 0, 0, tzinfo=timezone.utc)


def _sqlite_async_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path}"


async def _create_store(tmp_path: Path, name: str = "ratelimit.db") -> Store:
    store = Store(_sqlite_async_url(tmp_path / name))
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return store


async def _seed_order(store: Store, order_id: str = "ord-1") -> None:
    async with store.write() as session:
        session.add(
            CertificatePolicy(
                id="pol-1",
                identifiers=["example.com"],
                ca_environment="letsencrypt-prod",
                challenge_method="dns-01",
                delegated_cname_target="acme.delegated.example",
                key_algorithm="ecdsa-p256",
            )
        )
        session.add(
            Agent(
                id="agent-1",
                hostname="agent-1.example.internal",
                mtls_fingerprint="a" * 64,
                cert_not_after=BASE_TIME + timedelta(days=365),
                supported_adapters=["nginx"],
            )
        )
        await session.flush()
        session.add(
            ServerCertificateInstance(
                id="inst-1",
                policy_id="pol-1",
                agent_id="agent-1",
                listen_address="0.0.0.0",
                listen_port=443,
                sni_hostname="example.com",
                adapter="nginx",
            )
        )
        await session.flush()
        session.add(
            CertificateRequest(
                id="req-1",
                instance_id="inst-1",
                generation=1,
                csr_pem="-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n",
                public_key_spki_sha256="b" * 64,
                submitted_by_agent_id="agent-1",
            )
        )
        await session.flush()
        session.add(
            Order(
                id=order_id,
                request_id="req-1",
                order_url=f"https://acme.example/order/{order_id}",
                status="pending",
            )
        )


def test_normalize_and_hash_identifiers() -> None:
    first = normalize_identifiers(["WWW.Example.COM.", " example.com ", "www.example.com"])
    second = normalize_identifiers(["example.com", "www.example.com."])
    assert first == ("example.com", "www.example.com")
    assert first == second
    assert compute_identifiers_hash(
        ["WWW.Example.COM.", "example.com"]
    ) == compute_identifiers_hash(["example.com", "www.example.com"])

    for bad in ([], [""], ["   "], ["."], "example.com"):
        with pytest.raises(ValueError):
            normalize_identifiers(bad)  # type: ignore[arg-type]


def test_gate_rejects_invalid_constructor_and_call_inputs() -> None:
    with pytest.raises(ValueError):
        RateLimitGate(max_certificates=0)
    with pytest.raises(ValueError):
        RateLimitGate(max_certificates=True)
    with pytest.raises(ValueError):
        RateLimitGate(window=timedelta(0))
    with pytest.raises(ValueError):
        RateLimitGate(window=timedelta(seconds=-1))


async def test_allows_five_then_blocks_sixth_with_retry_after(tmp_path: Path) -> None:
    gate = RateLimitGate()
    assert DEFAULT_MAX_CERTIFICATES == 5
    assert DEFAULT_WINDOW == timedelta(days=7)

    async with await _create_store(tmp_path) as store:
        timestamps = [BASE_TIME + timedelta(hours=i) for i in range(5)]
        for idx, ts in enumerate(timestamps):
            async with store.write() as session:
                bucket = await gate.check_and_reserve(
                    session,
                    ["Example.COM.", "www.example.com"] if idx % 2 else ["WWW.example.com", "example.com"],
                    "letsencrypt-prod",
                    is_ari_replace=False,
                    now=ts,
                )
                assert bucket.order_id is None
                assert bucket.ari_exempt is False
                assert bucket.operator_override is False

        with pytest.raises(RateLimitExceededError) as exc_info:
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    ["example.com", "www.example.com"],
                    "letsencrypt-prod",
                    is_ari_replace=False,
                    now=BASE_TIME + timedelta(hours=6),
                )

        err = exc_info.value
        assert err.identifiers_hash == compute_identifiers_hash(["example.com", "www.example.com"])
        assert err.ca_environment == "letsencrypt-prod"
        assert err.used_count == 5
        assert err.limit == 5
        assert err.window == timedelta(days=7)
        assert err.retry_after_at == timestamps[0] + timedelta(days=7)

        async with store.read() as session:
            rows = list((await session.execute(select(RateLimitBucket))).scalars().all())
        assert len(rows) == 5


async def test_ca_environment_isolation_and_window_expiry_boundary(tmp_path: Path) -> None:
    gate = RateLimitGate()
    identifiers = ["example.com"]

    async with await _create_store(tmp_path) as store:
        for i in range(5):
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    identifiers,
                    "letsencrypt-prod",
                    is_ari_replace=False,
                    now=BASE_TIME + timedelta(minutes=i),
                )

        async with store.write() as session:
            staging_bucket = await gate.check_and_reserve(
                session,
                identifiers,
                "letsencrypt-staging",
                is_ari_replace=False,
                now=BASE_TIME + timedelta(hours=1),
            )
        assert staging_bucket.ca_environment == "letsencrypt-staging"

        # 1 microsecond before 7-day expiry: oldest row still counts.
        with pytest.raises(RateLimitExceededError):
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    identifiers,
                    "letsencrypt-prod",
                    is_ari_replace=False,
                    now=BASE_TIME + timedelta(days=7) - timedelta(microseconds=1),
                )

        # Exactly 7 days after oldest row: oldest row has expired.
        async with store.write() as session:
            replacement = await gate.check_and_reserve(
                session,
                identifiers,
                "letsencrypt-prod",
                is_ari_replace=False,
                now=BASE_TIME + timedelta(days=7),
            )
        assert replacement.issued_at == BASE_TIME + timedelta(days=7)


async def test_ari_replace_is_exempt_and_operator_override_still_counts(tmp_path: Path) -> None:
    gate = RateLimitGate()
    identifiers = ["example.com"]

    async with await _create_store(tmp_path) as store:
        # ARI replacement before quota fill must not consume non-ARI quota.
        async with store.write() as session:
            ari_first = await gate.check_and_reserve(
                session,
                identifiers,
                "letsencrypt-prod",
                is_ari_replace=True,
                now=BASE_TIME,
            )
        assert ari_first.ari_exempt is True

        for i in range(5):
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    identifiers,
                    "letsencrypt-prod",
                    is_ari_replace=False,
                    now=BASE_TIME + timedelta(hours=i + 1),
                )

        # ARI replacement still succeeds when quota is full.
        async with store.write() as session:
            ari_second = await gate.check_and_reserve(
                session,
                identifiers,
                "letsencrypt-prod",
                is_ari_replace=True,
                now=BASE_TIME + timedelta(hours=6),
            )
        assert ari_second.ari_exempt is True

        # Operator override bypasses the check, and counts toward future checks.
        async with store.write() as session:
            override_bucket = await gate.check_and_reserve(
                session,
                identifiers,
                "letsencrypt-prod",
                is_ari_replace=False,
                operator_override=True,
                now=BASE_TIME + timedelta(hours=7),
            )
        assert override_bucket.operator_override is True
        assert override_bucket.ari_exempt is False

        with pytest.raises(RateLimitExceededError) as exc_info:
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    identifiers,
                    "letsencrypt-prod",
                    is_ari_replace=False,
                    now=BASE_TIME + timedelta(hours=8),
                )
        assert exc_info.value.used_count == 6
        assert exc_info.value.retry_after_at == BASE_TIME + timedelta(hours=2, days=7)


async def test_attach_order_and_release_reservation(tmp_path: Path) -> None:
    gate = RateLimitGate()

    async with await _create_store(tmp_path) as store:
        await _seed_order(store, "ord-1")

        async with store.write() as session:
            unlinked = await gate.check_and_reserve(
                session,
                ["unlinked.example.com"],
                "letsencrypt-prod",
                is_ari_replace=False,
                now=BASE_TIME,
            )
            linked = await gate.check_and_reserve(
                session,
                ["example.com"],
                "letsencrypt-prod",
                is_ari_replace=False,
                now=BASE_TIME,
            )
            await gate.attach_order(session, linked.id, "ord-1")

        async with store.write() as session:
            assert await gate.release_reservation(session, linked.id) is False
            assert await gate.release_reservation(session, unlinked.id) is True
            assert await gate.release_reservation(session, unlinked.id) is False

        async with store.read() as session:
            assert await session.get(RateLimitBucket, unlinked.id) is None
            stored_linked = await session.get(RateLimitBucket, linked.id)
            assert stored_linked is not None
            assert stored_linked.order_id == "ord-1"


async def test_request_id_tracks_and_reuses_unlinked_reservation(
    tmp_path: Path,
) -> None:
    gate = RateLimitGate(max_certificates=5, window=timedelta(days=7))
    identifiers = ["example.com"]

    async with await _create_store(tmp_path) as store:
        await _seed_order(store, "ord-1")

        with pytest.raises(ValueError):
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    identifiers,
                    "letsencrypt-prod",
                    is_ari_replace=False,
                    request_id="   ",
                    now=BASE_TIME,
                )

        with pytest.raises(ValueError):
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    identifiers,
                    "letsencrypt-prod",
                    is_ari_replace=True,
                    replaces_cert_id="",
                    now=BASE_TIME,
                )

        # Reserve with request_id and replaces_cert_id, then retry with same request_id.
        async with store.write() as session:
            first = await gate.check_and_reserve(
                session,
                identifiers,
                "letsencrypt-prod",
                is_ari_replace=False,
                operator_override=True,
                request_id="req-1",
                replaces_cert_id="cert-old",
                now=BASE_TIME,
            )
            assert first.request_id == "req-1"
            assert first.replaces_cert_id == "cert-old"

        async with store.write() as session:
            reused = await gate.check_and_reserve(
                session,
                identifiers,
                "letsencrypt-prod",
                is_ari_replace=False,
                operator_override=False,
                request_id="req-1",
                replaces_cert_id=None,
                now=BASE_TIME + timedelta(minutes=5),
            )
            assert reused.id == first.id
            assert reused.replaces_cert_id is None
            assert reused.operator_override is True

        async with store.read() as session:
            rows = list((await session.execute(select(RateLimitBucket))).scalars().all())
            assert len(rows) == 1


async def test_mismatched_ari_exempt_unlinked_reservation_replaced_and_quota_enforced(
    tmp_path: Path,
) -> None:
    gate = RateLimitGate(max_certificates=5, window=timedelta(days=7))
    identifiers = ["example.com"]

    async with await _create_store(tmp_path) as store:
        await _seed_order(store, "ord-1")
        for i in range(5):
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    identifiers,
                    "letsencrypt-prod",
                    is_ari_replace=False,
                    now=BASE_TIME + timedelta(minutes=i),
                )

        async with store.write() as session:
            stale_ari = await gate.check_and_reserve(
                session,
                identifiers,
                "letsencrypt-prod",
                is_ari_replace=True,
                request_id="req-1",
                replaces_cert_id="cert-ari-1",
                now=BASE_TIME + timedelta(hours=1),
            )
            assert stale_ari.ari_exempt is True
            assert stale_ari.replaces_cert_id == "cert-ari-1"

        # Switching to non-ARI deletes the mismatched unlinked ARI reservation and blocks on full quota.
        with pytest.raises(RateLimitExceededError) as exc_info:
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    identifiers,
                    "letsencrypt-prod",
                    is_ari_replace=False,
                    request_id="req-1",
                    replaces_cert_id=None,
                    now=BASE_TIME + timedelta(hours=2),
                )
        assert exc_info.value.used_count == 5

        async with store.read() as session:
            # Note: Store.write() rolls back on exception, so verify inside a non-raising check
            # that stale_ari replacement deletes the stale row when quota allows.
            assert await session.get(RateLimitBucket, stale_ari.id) is not None

        # After quota expires, switching from ARI to non-ARI replaces the stale row cleanly.
        async with store.write() as session:
            non_ari = await gate.check_and_reserve(
                session,
                identifiers,
                "letsencrypt-prod",
                is_ari_replace=False,
                request_id="req-1",
                replaces_cert_id=None,
                now=BASE_TIME + timedelta(days=8),
            )
            assert non_ari.id != stale_ari.id
            assert non_ari.ari_exempt is False
            assert non_ari.replaces_cert_id is None
            assert non_ari.request_id == "req-1"

        async with store.read() as session:
            assert await session.get(RateLimitBucket, stale_ari.id) is None


async def test_stale_unlinked_reservation_not_reused_past_window(
    tmp_path: Path,
) -> None:
    gate = RateLimitGate(max_certificates=5, window=timedelta(days=7))
    identifiers = ["example.com"]

    async with await _create_store(tmp_path) as store:
        await _seed_order(store, "ord-1")
        async with store.write() as session:
            stale = await gate.check_and_reserve(
                session,
                identifiers,
                "letsencrypt-prod",
                is_ari_replace=False,
                request_id="req-1",
                now=BASE_TIME,
            )

        for i in range(5):
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    identifiers,
                    "letsencrypt-prod",
                    is_ari_replace=False,
                    now=BASE_TIME + timedelta(days=8, hours=i),
                )

        with pytest.raises(RateLimitExceededError) as exc_info:
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    identifiers,
                    "letsencrypt-prod",
                    is_ari_replace=False,
                    request_id="req-1",
                    now=BASE_TIME + timedelta(days=8, hours=5),
                )
        assert exc_info.value.used_count == 5

        fresh_time = BASE_TIME + timedelta(days=16)
        async with store.write() as session:
            fresh = await gate.check_and_reserve(
                session,
                identifiers,
                "letsencrypt-prod",
                is_ari_replace=False,
                request_id="req-1",
                now=fresh_time,
            )
            assert fresh.id != stale.id
            assert fresh.issued_at == fresh_time
            assert fresh.request_id == "req-1"

        async with store.read() as session:
            assert await session.get(RateLimitBucket, stale.id) is None


@pytest.mark.parametrize(
    ("old_identifiers", "old_env"),
    [
        (["example.com"], "letsencrypt-staging"),
        (["other.example.com"], "letsencrypt-prod"),
    ],
)
async def test_mismatched_env_or_identifiers_unlinked_reservation_replaced(
    tmp_path: Path,
    old_identifiers: list[str],
    old_env: str,
) -> None:
    gate = RateLimitGate(max_certificates=5, window=timedelta(days=7))
    target_identifiers = ["example.com"]
    target_env = "letsencrypt-prod"

    async with await _create_store(tmp_path) as store:
        await _seed_order(store, "ord-1")
        for i in range(5):
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    target_identifiers,
                    target_env,
                    is_ari_replace=False,
                    now=BASE_TIME + timedelta(minutes=i),
                )

        async with store.write() as session:
            mismatched = await gate.check_and_reserve(
                session,
                old_identifiers,
                old_env,
                is_ari_replace=False,
                request_id="req-1",
                now=BASE_TIME + timedelta(hours=1),
            )

        with pytest.raises(RateLimitExceededError) as exc_info:
            async with store.write() as session:
                await gate.check_and_reserve(
                    session,
                    target_identifiers,
                    target_env,
                    is_ari_replace=False,
                    request_id="req-1",
                    now=BASE_TIME + timedelta(hours=2),
                )
        assert exc_info.value.used_count == 5

        fresh_time = BASE_TIME + timedelta(days=8)
        async with store.write() as session:
            fresh = await gate.check_and_reserve(
                session,
                target_identifiers,
                target_env,
                is_ari_replace=False,
                request_id="req-1",
                now=fresh_time,
            )
            assert fresh.id != mismatched.id
            assert fresh.identifiers_hash == compute_identifiers_hash(target_identifiers)
            assert fresh.ca_environment == target_env
            assert fresh.issued_at == fresh_time
            assert fresh.request_id == "req-1"

        async with store.read() as session:
            assert await session.get(RateLimitBucket, mismatched.id) is None
