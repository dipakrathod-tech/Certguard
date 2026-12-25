from __future__ import annotations

import asyncio
import sqlite3
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.exc import IntegrityError, StatementError

from certguard.controller.db import (
    Agent,
    AgentJoinToken,
    AuditLog,
    Base,
    CertificatePolicy,
    CertificateRequest,
    Challenge,
    IssuedCert,
    Order,
    RateLimitBucket,
    ServerCertificateInstance,
    Store,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ALEMBIC_INI = REPO_ROOT / "alembic.ini"

EXPECTED_TABLES = {
    "certificate_policies",
    "agents",
    "agent_join_tokens",
    "server_certificate_instances",
    "certificate_requests",
    "orders",
    "challenges",
    "issued_certs",
    "rate_limit_buckets",
    "audit_logs",
    "controller_settings",
}


def _sqlite_async_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path}"


def _sqlite_sync_url(db_path: Path) -> str:
    return f"sqlite:///{db_path}"


def _alembic_config(db_path: Path | None = None) -> Config:
    cfg = Config(str(ALEMBIC_INI))
    if db_path is not None:
        cfg.set_main_option("sqlalchemy.url", _sqlite_async_url(db_path))
    return cfg


async def _upgrade_head(db_path: Path) -> None:
    await asyncio.to_thread(command.upgrade, _alembic_config(db_path), "head")


def _sample_policy(policy_id: str = "pol-1", **overrides: object) -> CertificatePolicy:
    fields: dict[str, object] = {
        "id": policy_id,
        "identifiers": ["example.com", "www.example.com"],
        "ca_environment": "letsencrypt-staging",
        "challenge_method": "dns-01",
        "delegated_cname_target": "acme.delegated.example",
        "key_algorithm": "ecdsa-p256",
        "rekey": True,
        "caa_check_enabled": True,
    }
    fields.update(overrides)
    return CertificatePolicy(**fields)


def _sample_agent(agent_id: str = "agent-1", **overrides: object) -> Agent:
    fields: dict[str, object] = {
        "id": agent_id,
        "hostname": f"{agent_id}.example.internal",
        "mtls_fingerprint": f"{agent_id:0<64}"[:64],
        "cert_not_after": datetime(2027, 6, 1, 0, 0, tzinfo=UTC),
        "supported_adapters": ["nginx"],
    }
    fields.update(overrides)
    return Agent(**fields)


def _sample_instance(
    instance_id: str = "inst-1",
    policy_id: str = "pol-1",
    agent_id: str = "agent-1",
    **overrides: object,
) -> ServerCertificateInstance:
    fields: dict[str, object] = {
        "id": instance_id,
        "policy_id": policy_id,
        "agent_id": agent_id,
        "listen_address": "0.0.0.0",
        "listen_port": 443,
        "sni_hostname": "example.com",
        "adapter": "nginx",
    }
    fields.update(overrides)
    return ServerCertificateInstance(**fields)


def test_alembic_upgrade_downgrade_upgrade_and_no_metadata_drift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "app.db"
    # Programmatic sqlalchemy.url must win over DATABASE_URL.
    monkeypatch.setenv("DATABASE_URL", _sqlite_async_url(tmp_path / "wrong.db"))
    cfg = _alembic_config(db_path)

    command.upgrade(cfg, "head")
    assert not (tmp_path / "wrong.db").exists()

    sync_engine = create_engine(_sqlite_sync_url(db_path))
    try:
        with sync_engine.connect() as conn:
            inspector = inspect(conn)
            tables = set(inspector.get_table_names()) - {"alembic_version"}
            assert tables == EXPECTED_TABLES
            assert "outbox_messages" not in tables

            instance_columns = {
                col["name"] for col in inspector.get_columns("server_certificate_instances")
            }
            assert "issuance_status" not in instance_columns

            migration_ctx = MigrationContext.configure(
                conn,
                opts={"compare_type": True},
            )
            diffs = compare_metadata(migration_ctx, Base.metadata)
            assert diffs == []
    finally:
        sync_engine.dispose()

    command.downgrade(cfg, "base")
    sync_engine = create_engine(_sqlite_sync_url(db_path))
    try:
        with sync_engine.connect() as conn:
            tables = set(inspect(conn).get_table_names()) - {"alembic_version"}
            assert tables == set()
    finally:
        sync_engine.dispose()

    command.upgrade(cfg, "head")
    sync_engine = create_engine(_sqlite_sync_url(db_path))
    try:
        with sync_engine.connect() as conn:
            tables = set(inspect(conn).get_table_names()) - {"alembic_version"}
            assert tables == EXPECTED_TABLES
    finally:
        sync_engine.dispose()


def test_migration_0002_preserves_existing_rows_and_roundtrips(tmp_path: Path) -> None:
    db_path = tmp_path / "upgrade_0002.db"
    cfg = _alembic_config(db_path)
    command.upgrade(cfg, "0001_initial_schema")

    now_iso = "2026-12-24 18:00:00+00:00"
    later_iso = "2027-03-24 18:00:00+00:00"
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute(
            """
            INSERT INTO certificate_policies (
                id, identifiers, ca_environment, challenge_method,
                delegated_cname_target, key_algorithm, rekey, caa_check_enabled,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "pol-1",
                '["example.com"]',
                "letsencrypt-staging",
                "dns-01",
                "acme.delegated.example",
                "ecdsa-p256",
                1,
                1,
                now_iso,
                now_iso,
            ),
        )
        conn.execute(
            """
            INSERT INTO agents (
                id, hostname, mtls_fingerprint, cert_not_after,
                supported_adapters, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "agent-1",
                "agent-1.example.internal",
                "a" * 64,
                later_iso,
                '["nginx"]',
                now_iso,
            ),
        )
        conn.execute(
            """
            INSERT INTO server_certificate_instances (
                id, policy_id, agent_id, desired_generation, deployment_epoch,
                observed_generation, last_attempted_epoch, listen_address,
                listen_port, sni_hostname, adapter, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "inst-1",
                "pol-1",
                "agent-1",
                1,
                0,
                0,
                0,
                "0.0.0.0",
                443,
                "example.com",
                "nginx",
                now_iso,
                now_iso,
            ),
        )
        conn.execute(
            """
            INSERT INTO certificate_requests (
                id, instance_id, generation, csr_pem,
                public_key_spki_sha256, submitted_by_agent_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "req-1",
                "inst-1",
                1,
                "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n",
                "b" * 64,
                "agent-1",
                now_iso,
            ),
        )
        conn.execute(
            """
            INSERT INTO orders (id, request_id, order_url, status, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("ord-1", "req-1", "https://acme.example/order/1", "valid", now_iso),
        )
        conn.execute(
            """
            INSERT INTO issued_certs (
                id, instance_id, order_id, cert_id,
                leaf_fingerprint_sha256, not_after, fullchain_pem, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "cert-1",
                "inst-1",
                "ord-1",
                "ari-cert-1",
                "c" * 64,
                later_iso,
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
                now_iso,
            ),
        )
        conn.execute(
            """
            INSERT INTO rate_limit_buckets (
                id, identifiers_hash, ca_environment, issued_at,
                order_id, ari_exempt, operator_override
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            ("rl-1", "d" * 64, "letsencrypt-staging", now_iso, "ord-1", 0, 0),
        )
        conn.commit()

    command.upgrade(cfg, "head")
    with sqlite3.connect(db_path) as conn:
        cert_row = conn.execute(
            """
            SELECT cert_id, ca_environment, account_url,
                   ari_replace_attempted_at, ari_replace_rejected_at
            FROM issued_certs WHERE id = 'cert-1'
            """
        ).fetchone()
        assert cert_row == ("ari-cert-1", None, None, None, None)

        bucket_row = conn.execute(
            """
            SELECT order_id, request_id, replaces_cert_id
            FROM rate_limit_buckets WHERE id = 'rl-1'
            """
        ).fetchone()
        assert bucket_row == ("ord-1", None, None)

    command.downgrade(cfg, "0001_initial_schema")
    with sqlite3.connect(db_path) as conn:
        cert_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(issued_certs)").fetchall()
        }
        assert "ca_environment" not in cert_cols
        assert "account_url" not in cert_cols
        assert "ari_replace_attempted_at" not in cert_cols
        assert "ari_replace_rejected_at" not in cert_cols
        assert (
            conn.execute("SELECT cert_id FROM issued_certs WHERE id = 'cert-1'").fetchone()
            == ("ari-cert-1",)
        )

        bucket_cols = {
            row[1]
            for row in conn.execute("PRAGMA table_info(rate_limit_buckets)").fetchall()
        }
        assert "request_id" not in bucket_cols
        assert "replaces_cert_id" not in bucket_cols

    command.upgrade(cfg, "head")
    with sqlite3.connect(db_path) as conn:
        cert_row = conn.execute(
            "SELECT ca_environment, account_url FROM issued_certs WHERE id = 'cert-1'"
        ).fetchone()
        assert cert_row == (None, None)


def test_migration_0004_adds_previous_mtls_fingerprint_and_roundtrips(tmp_path: Path) -> None:
    db_path = tmp_path / "upgrade_0004.db"
    cfg = _alembic_config(db_path)
    command.upgrade(cfg, "0003_challenge_dns_record_ref")
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO agents (
                id, hostname, mtls_fingerprint, cert_not_after,
                supported_adapters, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "agent-1",
                "agent-1.example.internal",
                "a" * 64,
                "2027-03-24 18:00:00+00:00",
                '["nginx"]',
                "2026-12-24 18:00:00+00:00",
            ),
        )
        conn.commit()
    command.upgrade(cfg, "head")
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT mtls_fingerprint, previous_mtls_fingerprint, previous_mtls_expires_at "
            "FROM agents WHERE id = 'agent-1'"
        ).fetchone()
        assert row == ("a" * 64, None, None)
    command.downgrade(cfg, "0003_challenge_dns_record_ref")
    command.upgrade(cfg, "head")


def test_migration_0003_preserves_existing_rows_and_roundtrips(tmp_path: Path) -> None:
    db_path = tmp_path / "upgrade_0003.db"
    cfg = _alembic_config(db_path)
    command.upgrade(cfg, "0002_ari_provenance_and_replace_state")

    now_iso = "2026-12-24 18:00:00+00:00"
    later_iso = "2027-03-24 18:00:00+00:00"
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute(
            """
            INSERT INTO certificate_policies (
                id, identifiers, ca_environment, challenge_method,
                delegated_cname_target, key_algorithm, rekey, caa_check_enabled,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "pol-1",
                '["example.com"]',
                "letsencrypt-staging",
                "dns-01",
                "acme.delegated.example",
                "ecdsa-p256",
                1,
                1,
                now_iso,
                now_iso,
            ),
        )
        conn.execute(
            """
            INSERT INTO agents (
                id, hostname, mtls_fingerprint, cert_not_after,
                supported_adapters, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "agent-1",
                "agent-1.example.internal",
                "a" * 64,
                later_iso,
                '["nginx"]',
                now_iso,
            ),
        )
        conn.execute(
            """
            INSERT INTO server_certificate_instances (
                id, policy_id, agent_id, desired_generation, deployment_epoch,
                observed_generation, last_attempted_epoch, listen_address,
                listen_port, sni_hostname, adapter, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "inst-1",
                "pol-1",
                "agent-1",
                1,
                0,
                0,
                0,
                "0.0.0.0",
                443,
                "example.com",
                "nginx",
                now_iso,
                now_iso,
            ),
        )
        conn.execute(
            """
            INSERT INTO certificate_requests (
                id, instance_id, generation, csr_pem,
                public_key_spki_sha256, submitted_by_agent_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "req-1",
                "inst-1",
                1,
                "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n",
                "b" * 64,
                "agent-1",
                now_iso,
            ),
        )
        conn.execute(
            """
            INSERT INTO orders (id, request_id, order_url, status, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("ord-1", "req-1", "https://acme.example/order/1", "pending", now_iso),
        )
        conn.execute(
            """
            INSERT INTO challenges (
                id, order_id, identifier, challenge_type, token,
                dns_record_name, dns_record_value, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "chal-1",
                "ord-1",
                "example.com",
                "dns-01",
                "tok-1",
                "_acme-challenge.auth.example.net",
                "val-1",
                "processing",
                now_iso,
            ),
        )
        conn.commit()

    command.upgrade(cfg, "head")
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT dns_record_name, dns_record_value, status, dns_zone_id, dns_record_id
            FROM challenges WHERE id = 'chal-1'
            """
        ).fetchone()
        assert row == ("_acme-challenge.auth.example.net", "val-1", "processing", None, None)

    command.downgrade(cfg, "0002_ari_provenance_and_replace_state")
    with sqlite3.connect(db_path) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(challenges)").fetchall()}
        assert "dns_zone_id" not in cols
        assert "dns_record_id" not in cols
        assert (
            conn.execute("SELECT id, status FROM challenges WHERE id = 'chal-1'").fetchone()
            == ("chal-1", "processing")
        )

    command.upgrade(cfg, "head")
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT dns_zone_id, dns_record_id FROM challenges WHERE id = 'chal-1'"
        ).fetchone()
        assert row == (None, None)


def test_alembic_uses_database_url_env_when_config_is_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "from_env.db"
    monkeypatch.setenv("DATABASE_URL", _sqlite_async_url(db_path))

    command.upgrade(_alembic_config(), "head")

    assert db_path.exists()
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name != 'alembic_version'"
        ).fetchall()
    assert {row[0] for row in rows} == EXPECTED_TABLES


async def test_sqlite_pragmas_configured_on_store_connections(tmp_path: Path) -> None:
    db_path = tmp_path / "pragmas.db"
    await _upgrade_head(db_path)

    async with (
        Store(_sqlite_async_url(db_path), busy_timeout_ms=3456) as store,
        store.read() as session,
    ):
        journal_mode = (await session.execute(text("PRAGMA journal_mode"))).scalar_one()
        foreign_keys = (await session.execute(text("PRAGMA foreign_keys"))).scalar_one()
        busy_timeout = (await session.execute(text("PRAGMA busy_timeout"))).scalar_one()
        synchronous = (await session.execute(text("PRAGMA synchronous"))).scalar_one()

    assert str(journal_mode).lower() == "wal"
    assert foreign_keys == 1
    assert busy_timeout == 3456
    assert synchronous == 1


async def test_write_starts_begin_immediate_before_any_dml(tmp_path: Path) -> None:
    db_path = tmp_path / "immediate.db"
    await _upgrade_head(db_path)

    async with (
        Store(_sqlite_async_url(db_path), busy_timeout_ms=5000) as store,
        store.write() as session,
    ):
        # Force connection checkout with read-only SQL; no DML executed.
        assert (await session.execute(text("SELECT 1"))).scalar_one() == 1

        other = sqlite3.connect(db_path, timeout=0, isolation_level=None)
        try:
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                other.execute("BEGIN IMMEDIATE")
        finally:
            other.close()


async def test_wal_reads_succeed_concurrently_during_open_write(tmp_path: Path) -> None:
    db_path = tmp_path / "wal_read.db"
    await _upgrade_head(db_path)

    async with Store(_sqlite_async_url(db_path)) as store:
        async with store.write() as session:
            session.add(_sample_policy("pol-committed"))

        async with store.write() as writer:
            writer.add(_sample_policy("pol-uncommitted"))
            await writer.flush()

            async def _read_ids() -> list[str]:
                async with store.read() as reader:
                    result = await reader.execute(select(CertificatePolicy.id))
                    return list(result.scalars().all())

            # Concurrent read from a separate task AND from inside the caller context
            # must both see only committed data without blocking.
            other_task_ids = await asyncio.wait_for(asyncio.create_task(_read_ids()), timeout=2.0)
            same_ctx_ids = await asyncio.wait_for(_read_ids(), timeout=2.0)

            assert other_task_ids == ["pol-committed"]
            assert same_ctx_ids == ["pol-committed"]

        async with store.read() as reader:
            all_ids = sorted((await reader.execute(select(CertificatePolicy.id))).scalars().all())
            assert all_ids == ["pol-committed", "pol-uncommitted"]


async def test_concurrent_writes_serialize_without_busy_errors(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent_writes.db"
    await _upgrade_head(db_path)

    count = 20
    async with Store(_sqlite_async_url(db_path), busy_timeout_ms=50) as store:
        async def _insert(idx: int) -> None:
            async with store.write() as session:
                session.add(
                    AuditLog(
                        id=f"log-{idx}",
                        actor="tester",
                        entity_type="certificate_policy",
                        entity_id="pol-1",
                        event_type="created",
                        detail_json={"idx": idx},
                    )
                )
                await asyncio.sleep(0)

        await asyncio.gather(*(_insert(i) for i in range(count)))

        async with store.read() as session:
            stored = list((await session.execute(select(AuditLog.id))).scalars().all())
            assert len(stored) == count
            assert set(stored) == {f"log-{i}" for i in range(count)}


async def test_write_rolls_back_on_exception_and_rejects_nested_write(tmp_path: Path) -> None:
    db_path = tmp_path / "rollback.db"
    await _upgrade_head(db_path)

    async with Store(_sqlite_async_url(db_path)) as store:
        with pytest.raises(RuntimeError, match="boom"):
            async with store.write() as session:
                session.add(_sample_policy("pol-rolled-back"))
                await session.flush()
                raise RuntimeError("boom")

        async with store.read() as session:
            assert (await session.execute(select(CertificatePolicy))).scalars().all() == []

        async with store.write() as session:
            session.add(_sample_policy("pol-outer"))
            with pytest.raises(RuntimeError, match="nested"):
                async with store.write():
                    pass

        async with store.read() as session:
            ids = list((await session.execute(select(CertificatePolicy.id))).scalars().all())
            assert ids == ["pol-outer"]


async def test_utc_datetime_normalizes_aware_values_and_rejects_naive(tmp_path: Path) -> None:
    db_path = tmp_path / "datetimes.db"
    await _upgrade_head(db_path)

    plus_530 = timezone(timedelta(hours=5, minutes=30))
    aware_value = datetime(2027, 1, 15, 18, 30, 45, tzinfo=plus_530)
    expected_utc = datetime(2027, 1, 15, 13, 0, 45, tzinfo=UTC)

    async with Store(_sqlite_async_url(db_path)) as store:
        async with store.write() as session:
            session.add(_sample_agent("agent-utc", cert_not_after=aware_value))

        async with store.read() as session:
            loaded = await session.get(Agent, "agent-utc")
            assert loaded is not None
            assert loaded.cert_not_after.tzinfo == UTC
            assert loaded.cert_not_after == expected_utc
            assert loaded.created_at.tzinfo == UTC

        with pytest.raises(StatementError) as exc_info:
            async with store.write() as session:
                session.add(
                    _sample_agent(
                        "agent-naive",
                        mtls_fingerprint="b" * 64,
                        cert_not_after=datetime(2027, 1, 15, 13, 0, 45),
                    )
                )
        assert isinstance(exc_info.value.orig, ValueError)


async def test_check_unique_and_foreign_key_constraints(tmp_path: Path) -> None:
    db_path = tmp_path / "constraints.db"
    await _upgrade_head(db_path)

    now = datetime(2026, 12, 24, 18, 0, tzinfo=UTC)
    later = now + timedelta(hours=1)

    async with Store(_sqlite_async_url(db_path)) as store:
        async with store.write() as session:
            session.add(_sample_policy("pol-1"))
            session.add(_sample_agent("agent-1"))
            await session.flush()
            session.add(_sample_instance("inst-1", "pol-1", "agent-1"))
            await session.flush()
            session.add(
                CertificateRequest(
                    id="req-1",
                    instance_id="inst-1",
                    generation=1,
                    csr_pem="-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n",
                    public_key_spki_sha256="c" * 64,
                    submitted_by_agent_id="agent-1",
                )
            )
            await session.flush()
            session.add(
                Order(
                    id="ord-1",
                    request_id="req-1",
                    order_url="https://acme.example/order/1",
                    status="pending",
                )
            )
            await session.flush()
            session.add(
                IssuedCert(
                    id="cert-1",
                    instance_id="inst-1",
                    order_id="ord-1",
                    cert_id="ari-cert-1",
                    leaf_fingerprint_sha256="d" * 64,
                    not_after=later,
                    fullchain_pem="-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
                )
            )
            session.add(
                RateLimitBucket(
                    id="rl-1",
                    identifiers_hash="e" * 64,
                    ca_environment="letsencrypt-staging",
                    issued_at=now,
                    order_id="ord-1",
                )
            )

        # challenge_method = 'dns-01'
        with pytest.raises(IntegrityError):
            async with store.write() as session:
                session.add(_sample_policy("pol-http01", challenge_method="http-01"))

        # key_algorithm IN ('ecdsa-p256', 'rsa-2048')
        with pytest.raises(IntegrityError):
            async with store.write() as session:
                session.add(_sample_policy("pol-md5", key_algorithm="md5"))

        # bound_agent_id IS NULL OR consumed_at IS NOT NULL
        with pytest.raises(IntegrityError):
            async with store.write() as session:
                session.add(
                    AgentJoinToken(
                        id="tok-1",
                        token_hash="f" * 64,
                        expires_at=later,
                        consumed_at=None,
                        bound_agent_id="agent-1",
                    )
                )

        # listen_port >= 1 AND listen_port <= 65535
        for bad_port in (0, 65536):
            with pytest.raises(IntegrityError):
                async with store.write() as session:
                    session.add(
                        _sample_instance(
                            f"inst-port-{bad_port}",
                            "pol-1",
                            "agent-1",
                            listen_port=bad_port,
                        )
                    )

        # Foreign key enforcement
        with pytest.raises(IntegrityError):
            async with store.write() as session:
                session.add(_sample_instance("inst-bad-fk", "missing-policy", "agent-1"))

        # Duplicate unique instance binding
        with pytest.raises(IntegrityError):
            async with store.write() as session:
                session.add(_sample_instance("inst-dup", "pol-1", "agent-1"))

        # challenges.challenge_type = 'dns-01'
        with pytest.raises(IntegrityError):
            async with store.write() as session:
                session.add(
                    Challenge(
                        id="chal-bad",
                        order_id="ord-1",
                        identifier="example.com",
                        challenge_type="http-01",
                        token="tok",
                        dns_record_name="_acme-challenge.example.com",
                        dns_record_value="val",
                        status="pending",
                    )
                )


async def test_backup_creates_standalone_sqlite_db_and_rejects_overwrite(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "live.db"
    await _upgrade_head(db_path)
    backup_dir = tmp_path / "backups"
    backup_path = backup_dir / "certguard's-backup.db"

    async with Store(_sqlite_async_url(db_path)) as store:
        async with store.write() as session:
            session.add(_sample_policy("pol-backed-up"))

        await store.backup(backup_path)

        assert backup_path.exists()
        assert not Path(f"{backup_path}-wal").exists()
        assert not Path(f"{backup_path}-shm").exists()

        with sqlite3.connect(backup_path) as conn:
            rows = conn.execute("SELECT id FROM certificate_policies").fetchall()
        assert rows == [("pol-backed-up",)]

        with pytest.raises(FileExistsError):
            await store.backup(backup_path)

        # Ensure pooled connection still runs BEGIN IMMEDIATE after an AUTOCOMMIT backup.
        async with store.write() as session:
            assert (await session.execute(text("SELECT 1"))).scalar_one() == 1
            other = sqlite3.connect(db_path, timeout=0, isolation_level=None)
            try:
                with pytest.raises(sqlite3.OperationalError, match="locked"):
                    other.execute("BEGIN IMMEDIATE")
            finally:
                other.close()


async def test_store_validates_init_args_and_disposes_cleanly(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        Store("")
    with pytest.raises(ValueError):
        Store("   ")
    with pytest.raises(ValueError):
        Store(_sqlite_async_url(tmp_path / "x.db"), busy_timeout_ms=-1)
    with pytest.raises(ValueError):
        Store(_sqlite_async_url(tmp_path / "x.db"), busy_timeout_ms=True)

    db_path = tmp_path / "dispose.db"
    await _upgrade_head(db_path)
    store = Store(_sqlite_async_url(db_path))
    async with store.read() as session:
        assert (await session.execute(text("SELECT 1"))).scalar_one() == 1
    await store.dispose()
