from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import select

from certguard.controller.agents.hub import AgentHub, create_join_token, revoke_agent
from certguard.controller.db.models import (
    Agent,
    AgentJoinToken,
    AuditLog,
    Base,
    CertificatePolicy,
    CertificateRequest,
    ServerCertificateInstance,
)
from certguard.controller.db.store import Store
from certguard.protocol.messages import CsrSubmitted, parse_controller_message


def _make_csr(identifiers: tuple[str, ...]) -> tuple[str, str]:
    import hashlib

    key = ec.generate_private_key(ec.SECP256R1())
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


class _FakeWebSocket:
    def __init__(self, incoming: list[str] | None = None) -> None:
        self.sent: list[str] = []
        self.closed: tuple[int, str] | None = None
        self._queue: asyncio.Queue[str | None] = asyncio.Queue()
        for item in incoming or ():
            self._queue.put_nowait(item)

    def push_disconnect(self) -> None:
        self._queue.put_nowait(None)

    async def send_text(self, data: str) -> None:
        self.sent.append(data)

    async def receive_text(self) -> str:
        from fastapi import WebSocketDisconnect

        item = await self._queue.get()
        if item is None:
            raise WebSocketDisconnect()
        return item

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed = (code, reason)
        self._queue.put_nowait(None)


async def _init_store(tmp_path: Path) -> Store:
    store = Store(f"sqlite+aiosqlite:///{tmp_path / 'hub.db'}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return store


async def test_create_join_token_stores_only_hash(tmp_path: Path) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    async with await _init_store(tmp_path) as store:
        token_id, raw = await create_join_token(store, ttl_seconds=300, now=now)
        async with store.read() as session:
            row = await session.get(AgentJoinToken, token_id)
            assert row is not None
            assert row.token_hash != raw
            assert len(row.token_hash) == 64
            assert row.expires_at == now + timedelta(seconds=300)


async def test_hub_push_csr_dispatch_supersede_and_revoke(tmp_path: Path) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    async with await _init_store(tmp_path) as store:
        async with store.write() as session:
            session.add(
                Agent(
                    id="ag-1",
                    hostname="edge-1",
                    mtls_fingerprint="a" * 64,
                    cert_not_after=now + timedelta(days=30),
                    supported_adapters=["nginx"],
                    created_at=now,
                )
            )
            session.add(
                CertificatePolicy(
                    id="pol-1",
                    identifiers=["example.com"],
                    ca_environment="staging",
                    challenge_method="dns-01",
                    delegated_cname_target="_acme.example.net",
                    key_algorithm="ecdsa-p256",
                    rekey=True,
                    caa_check_enabled=True,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                ServerCertificateInstance(
                    id="inst-1",
                    policy_id="pol-1",
                    agent_id="ag-1",
                    desired_generation=1,
                    listen_address="0.0.0.0",
                    listen_port=443,
                    sni_hostname="example.com",
                    adapter="nginx",
                    created_at=now,
                    updated_at=now,
                )
            )

        woken = 0

        async def _wake() -> None:
            nonlocal woken
            woken += 1

        hub = AgentHub(store, on_csr_accepted=_wake, clock=lambda: now)
        csr_pem, spki = _make_csr(("example.com",))
        msg = CsrSubmitted(
            instance_id="inst-1",
            generation=1,
            csr_pem=csr_pem,
            public_key_spki_sha256=spki,
        )
        ws1: Any = _FakeWebSocket([msg.model_dump_json()])
        task1 = asyncio.create_task(hub.handle_connection("ag-1", "a" * 64, ws1))
        await asyncio.sleep(0.05)

        assert woken == 1
        assert len(ws1.sent) == 1
        snap = parse_controller_message(ws1.sent[0])
        assert len(snap.instances) == 1
        assert snap.instances[0].csr is not None

        # New connection supersedes ws1 cleanly.
        ws2: Any = _FakeWebSocket()
        task2 = asyncio.create_task(hub.handle_connection("ag-1", "a" * 64, ws2))
        await asyncio.sleep(0.05)
        await task1
        assert ws1.closed == (1012, "superseded")
        assert "ag-1" in hub.connected_agent_ids()

        # Revoking agent immediately disconnects live ws2.
        assert await revoke_agent(store, hub, "ag-1", now=now) is True
        await task2
        assert ws2.closed == (1008, "agent revoked")
        assert hub.connected_agent_ids() == frozenset()

        async with store.read() as session:
            req = (await session.execute(select(CertificateRequest))).scalar_one()
            assert req.submitted_by_agent_id == "ag-1"
            events = [
                row.event_type
                for row in (await session.execute(select(AuditLog))).scalars().all()
            ]
            assert "agent_revoked" in events


async def test_hub_closes_invalid_payload_and_sweeps_revoked(tmp_path: Path) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    async with await _init_store(tmp_path) as store:
        async with store.write() as session:
            session.add(
                Agent(
                    id="ag-2",
                    hostname="edge-2",
                    mtls_fingerprint="b" * 64,
                    cert_not_after=now + timedelta(days=30),
                    supported_adapters=["nginx"],
                    created_at=now,
                )
            )
        hub = AgentHub(store, clock=lambda: now)
        bad_ws: Any = _FakeWebSocket(["{not valid json"])
        await hub.handle_connection("ag-2", "b" * 64, bad_ws)
        assert bad_ws.closed == (1003, "invalid message")

        ws_sweep: Any = _FakeWebSocket()
        task = asyncio.create_task(hub.handle_connection("ag-2", "b" * 64, ws_sweep))
        await asyncio.sleep(0.05)
        async with store.write() as session:
            agent = await session.get(Agent, "ag-2")
            assert agent is not None
            agent.revoked_at = now
        assert await hub.sweep_revoked() == 1
        await task
        assert ws_sweep.closed == (1008, "agent revoked or rotated")


async def test_hub_rejects_revoked_or_superseded_agent_on_connect_and_cancels_cleanly(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    async with await _init_store(tmp_path) as store:
        async with store.write() as session:
            session.add(
                Agent(
                    id="ag-race",
                    hostname="edge-race",
                    mtls_fingerprint="c" * 64,
                    cert_not_after=now + timedelta(days=30),
                    supported_adapters=["nginx"],
                    created_at=now,
                )
            )
            session.add(
                CertificatePolicy(
                    id="pol-race",
                    identifiers=["race.example.com"],
                    ca_environment="staging",
                    challenge_method="dns-01",
                    delegated_cname_target="_acme.example.net",
                    key_algorithm="ecdsa-p256",
                    rekey=True,
                    caa_check_enabled=True,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                ServerCertificateInstance(
                    id="inst-race",
                    policy_id="pol-race",
                    agent_id="ag-race",
                    desired_generation=1,
                    listen_address="0.0.0.0",
                    listen_port=443,
                    sni_hostname="race.example.com",
                    adapter="nginx",
                    created_at=now,
                    updated_at=now,
                )
            )

        hub = AgentHub(store, clock=lambda: now)
        csr_pem, spki = _make_csr(("race.example.com",))
        csr_msg = CsrSubmitted(
            instance_id="inst-race",
            generation=1,
            csr_pem=csr_pem,
            public_key_spki_sha256=spki,
        )

        # Finding #1: revoked agent connecting through handle_connection must be rejected.
        assert await revoke_agent(store, hub, "ag-race", now=now) is True
        revoked_ws: Any = _FakeWebSocket([csr_msg.model_dump_json()])
        revoked_ws.push_disconnect()
        await asyncio.wait_for(
            hub.handle_connection("ag-race", "c" * 64, revoked_ws),
            timeout=2.0,
        )
        assert revoked_ws.closed == (1008, "agent revoked or rotated")
        assert revoked_ws.sent == []
        async with store.read() as session:
            agent = await session.get(Agent, "ag-race")
            assert agent is not None
            assert agent.last_heartbeat_at is None
            reqs = (await session.execute(select(CertificateRequest))).scalars().all()
            assert reqs == []

        # Finding #2: superseded fingerprint must never evict active renewed session.
        async with store.write() as session:
            agent = await session.get(Agent, "ag-race")
            assert agent is not None
            agent.revoked_at = None
            agent.mtls_fingerprint = "d" * 64
        ws_new: Any = _FakeWebSocket()
        task_new = asyncio.create_task(hub.handle_connection("ag-race", "d" * 64, ws_new))
        await asyncio.sleep(0.05)
        ws_old: Any = _FakeWebSocket()
        ws_old.push_disconnect()
        await asyncio.wait_for(
            hub.handle_connection("ag-race", "c" * 64, ws_old),
            timeout=2.0,
        )
        assert ws_old.closed == (1008, "agent revoked or rotated")
        assert ws_new.closed is None
        assert "ag-race" in hub.connected_agent_ids()

        # Finding #6: task cancellation during _close_socket must unregister session.
        class _CancellingCloseWebSocket(_FakeWebSocket):
            async def close(self, code: int = 1000, reason: str = "") -> None:
                self.closed = (code, reason)
                await asyncio.sleep(10.0)

        ws_hang: Any = _CancellingCloseWebSocket()
        task_hang = asyncio.create_task(hub.handle_connection("ag-race", "d" * 64, ws_hang))
        await asyncio.sleep(0.05)
        await task_new
        ws_cancel: Any = _FakeWebSocket()
        ws_cancel.push_disconnect()
        task_cancel = asyncio.create_task(hub.handle_connection("ag-race", "d" * 64, ws_cancel))
        await asyncio.sleep(0.02)
        task_cancel.cancel()
        try:
            await task_cancel
        except asyncio.CancelledError:
            pass
        ws_hang.push_disconnect()
        await task_hang
        assert hub.connected_agent_ids() == frozenset()


async def test_run_revocation_sweep_survives_transient_error(tmp_path: Path) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    async with await _init_store(tmp_path) as store:
        hub = AgentHub(store, revocation_sweep_seconds=0.01, clock=lambda: now)
        calls = 0
        stop = asyncio.Event()

        async def _flaky_sweep() -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("transient sqlite OperationalError")
            stop.set()
            return 0

        hub.sweep_revoked = _flaky_sweep  # type: ignore[method-assign]
        await asyncio.wait_for(hub.run_revocation_sweep(stop), timeout=1.0)
        assert calls >= 2


async def test_hub_closes_binary_ws_frame_with_1003(tmp_path: Path) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    async with await _init_store(tmp_path) as store:
        async with store.write() as session:
            session.add(
                Agent(
                    id="ag-bin",
                    hostname="edge-bin",
                    mtls_fingerprint="e" * 64,
                    cert_not_after=now + timedelta(days=30),
                    supported_adapters=["nginx"],
                    created_at=now,
                )
            )
        hub = AgentHub(store, clock=lambda: now)

        class _BinaryWs(_FakeWebSocket):
            async def receive_text(self) -> str:
                raise KeyError("text")

            async def receive(self) -> dict[str, Any]:
                return {"type": "websocket.receive", "bytes": b"\x00\x01"}

        ws: Any = _BinaryWs()
        await asyncio.wait_for(hub.handle_connection("ag-bin", "e" * 64, ws), timeout=2.0)
        assert ws.closed == (1003, "invalid message")
