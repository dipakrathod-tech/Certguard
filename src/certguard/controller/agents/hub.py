from __future__ import annotations

import asyncio
import hashlib
import logging
import secrets
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi import WebSocket, WebSocketDisconnect
from sqlalchemy import select

from certguard.controller.agents.sync import (
    handle_csr_submitted,
    handle_deployment_reported,
    read_active_desired_state,
)
from certguard.controller.db.models import Agent, AgentJoinToken, AuditLog, utc_now
from certguard.controller.db.store import Store
from certguard.controller.notify import FailureAlertCallback
from certguard.protocol.errors import ProtocolError
from certguard.protocol.messages import (
    CsrSubmitted,
    DeploymentReported,
    parse_agent_message,
)

logger = logging.getLogger(__name__)


def hash_join_token(raw_token: str) -> str:
    """Compute the lowercase SHA-256 hex digest of an AgentJoinToken."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


async def create_join_token(
    store: Store,
    *,
    ttl_seconds: int = 900,
    actor: str = "controller:operator",
    now: datetime | None = None,
) -> tuple[str, str]:
    """Create and persist a single-use hashed AgentJoinToken; return (id, raw_token)."""
    if isinstance(ttl_seconds, bool) or ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be a positive integer")
    ts = now if now is not None else utc_now()
    token_id = uuid4().hex
    raw_token = secrets.token_urlsafe(32)
    expires_at = ts + timedelta(seconds=ttl_seconds)

    async with store.write() as session:
        session.add(
            AgentJoinToken(
                id=token_id,
                token_hash=hash_join_token(raw_token),
                expires_at=expires_at,
                created_at=ts,
            )
        )
        session.add(
            AuditLog(
                id=uuid4().hex,
                actor=actor,
                entity_type="agent_join_token",
                entity_id=token_id,
                event_type="join_token_created",
                detail_json={"expires_at": expires_at.isoformat()},
                created_at=ts,
            )
        )
    return token_id, raw_token


@dataclass(slots=True)
class AgentSession:
    """Active WebSocket connection for one authenticated agent."""

    agent_id: str
    cert_fingerprint: str
    websocket: WebSocket
    _send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    _last_heartbeat_persisted: datetime | None = None


class AgentHub:
    """Tracks active mTLS agent WebSockets and pushes DesiredAgentState snapshots."""

    def __init__(
        self,
        store: Store,
        *,
        on_csr_accepted: Callable[[], Awaitable[None]] | None = None,
        on_failure: FailureAlertCallback | None = None,
        revocation_sweep_seconds: float = 5.0,
        heartbeat_persist_seconds: float = 30.0,
        max_message_bytes: int = 1_048_576,
        send_timeout_seconds: float = 5.0,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._store = store
        self._on_csr_accepted = on_csr_accepted
        self._on_failure = on_failure
        self._revocation_sweep_seconds = revocation_sweep_seconds
        self._heartbeat_persist_seconds = heartbeat_persist_seconds
        self._max_message_bytes = max_message_bytes
        self._send_timeout_seconds = send_timeout_seconds
        self._clock: Callable[[], datetime] = clock if clock is not None else utc_now
        self._sessions: dict[str, AgentSession] = {}

    def _now(self) -> datetime:
        ts = self._clock()
        if ts.tzinfo is None or ts.utcoffset() is None:
            raise ValueError("clock() must return a timezone-aware datetime")
        return ts.astimezone(UTC)

    def connected_agent_ids(self) -> frozenset[str]:
        return frozenset(self._sessions)

    async def _close_socket(
        self,
        websocket: WebSocket,
        *,
        code: int,
        reason: str,
    ) -> None:
        with suppress(Exception):
            await asyncio.wait_for(
                websocket.close(code=code, reason=reason),
                timeout=2.0,
            )

    def _unregister(self, session: AgentSession) -> None:
        if self._sessions.get(session.agent_id) is session:
            self._sessions.pop(session.agent_id, None)

    async def disconnect_agent(
        self,
        agent_id: str,
        *,
        code: int = 1008,
        reason: str = "disconnected",
    ) -> bool:
        session = self._sessions.pop(agent_id, None)
        if session is None:
            return False
        await self._close_socket(session.websocket, code=code, reason=reason)
        return True

    async def close_all(self) -> None:
        sessions = list(self._sessions.values())
        self._sessions.clear()
        await asyncio.gather(
            *(self._close_socket(s.websocket, code=1001, reason="shutdown") for s in sessions),
            return_exceptions=True,
        )

    async def _send_desired_state(self, session: AgentSession) -> bool:
        try:
            async with session._send_lock:
                snapshot = await read_active_desired_state(
                    self._store,
                    session.agent_id,
                    session.cert_fingerprint,
                )
                if snapshot is None:
                    self._unregister(session)
                    await self._close_socket(
                        session.websocket,
                        code=1008,
                        reason="agent revoked or rotated",
                    )
                    return False
                payload = snapshot.model_dump_json()
                await asyncio.wait_for(
                    session.websocket.send_text(payload),
                    timeout=self._send_timeout_seconds,
                )
        except (OSError, RuntimeError, TimeoutError, WebSocketDisconnect):
            self._unregister(session)
            await self._close_socket(session.websocket, code=1011, reason="send failed")
            return False
        return True

    async def notify_agent(self, agent_id: str) -> bool:
        """Compute and push DesiredAgentState outside Store.write() if connected."""
        session = self._sessions.get(agent_id)
        if session is None:
            return False
        return await self._send_desired_state(session)

    async def _persist_heartbeat(self, session: AgentSession, *, force: bool = False) -> None:
        now = self._now()
        if (
            not force
            and session._last_heartbeat_persisted is not None
            and (now - session._last_heartbeat_persisted).total_seconds()
            < self._heartbeat_persist_seconds
        ):
            return
        async with self._store.write() as db_session:
            agent = await db_session.get(Agent, session.agent_id)
            if (
                agent is not None
                and agent.revoked_at is None
                and agent.mtls_fingerprint == session.cert_fingerprint
            ):
                agent.last_heartbeat_at = now
                session._last_heartbeat_persisted = now

    async def sweep_revoked(self) -> int:
        """Close active sockets for agents that are revoked, missing, or rotated."""
        active_sessions = list(self._sessions.values())
        if not active_sessions:
            return 0
        agent_ids = [session.agent_id for session in active_sessions]
        async with self._store.read() as db_session:
            agents = {
                agent.id: agent
                for agent in (
                    await db_session.execute(
                        select(Agent).where(Agent.id.in_(agent_ids))
                    )
                )
                .scalars()
                .all()
            }

        disconnected = 0
        for session in active_sessions:
            agent = agents.get(session.agent_id)
            if (
                agent is None
                or agent.revoked_at is not None
                or agent.mtls_fingerprint != session.cert_fingerprint
            ) and self._sessions.get(session.agent_id) is session:
                self._sessions.pop(session.agent_id, None)
                await self._close_socket(
                    session.websocket,
                    code=1008,
                    reason="agent revoked or rotated",
                )
                disconnected += 1
        return disconnected

    async def run_revocation_sweep(self, stop_event: asyncio.Event) -> None:
        while not stop_event.is_set():
            try:
                await self.sweep_revoked()
            except Exception:
                logger.exception("revocation sweep failed")
            try:
                await asyncio.wait_for(
                    stop_event.wait(),
                    timeout=self._revocation_sweep_seconds,
                )
            except TimeoutError:
                continue

    async def handle_connection(
        self,
        agent_id: str,
        cert_fingerprint: str,
        websocket: WebSocket,
    ) -> None:
        # Serialize validation + session registration against revoke_agent/reenroll_agent
        # via SQLite's write lock so a revoked or rotated cert can never register after commit
        # and a valid session is visible to disconnect_agent() immediately after commit.
        session = AgentSession(
            agent_id=agent_id,
            cert_fingerprint=cert_fingerprint,
            websocket=websocket,
        )
        previous: AgentSession | None = None
        accepted = False
        now = self._now()
        try:
            async with self._store.write() as db_session:
                agent = await db_session.get(Agent, agent_id)
                if (
                    agent is not None
                    and agent.revoked_at is None
                    and agent.mtls_fingerprint == cert_fingerprint
                ):
                    if agent.previous_mtls_fingerprint is not None:
                        agent.previous_mtls_fingerprint = None
                    if agent.previous_mtls_expires_at is not None:
                        agent.previous_mtls_expires_at = None
                    agent.last_heartbeat_at = now
                    previous = self._sessions.get(agent_id)
                    self._sessions[agent_id] = session
                    accepted = True
        except BaseException:
            if self._sessions.get(agent_id) is session:
                if previous is not None:
                    self._sessions[agent_id] = previous
                else:
                    self._sessions.pop(agent_id, None)
            raise

        if not accepted:
            await self._close_socket(websocket, code=1008, reason="agent revoked or rotated")
            return

        session._last_heartbeat_persisted = now
        try:
            if previous is not None and previous.websocket is not websocket:
                await self._close_socket(previous.websocket, code=1012, reason="superseded")
            if not await self._send_desired_state(session):
                return

            while True:
                try:
                    raw_text = await websocket.receive_text()
                except KeyError:
                    await self._close_socket(websocket, code=1003, reason="invalid message")
                    return
                if len(raw_text.encode("utf-8")) > self._max_message_bytes:
                    await self._close_socket(websocket, code=1009, reason="message too large")
                    return
                try:
                    message = parse_agent_message(raw_text)
                except ProtocolError:
                    await self._close_socket(websocket, code=1003, reason="invalid message")
                    return

                await self._persist_heartbeat(session)
                if isinstance(message, CsrSubmitted):
                    await handle_csr_submitted(
                        self._store,
                        agent_id,
                        message,
                        on_accepted=self._on_csr_accepted,
                        now=self._now(),
                    )
                elif isinstance(message, DeploymentReported):
                    await handle_deployment_reported(
                        self._store,
                        agent_id,
                        message,
                        on_failure=self._on_failure,
                        now=self._now(),
                    )
        except WebSocketDisconnect:
            return
        finally:
            self._unregister(session)


async def revoke_agent(
    store: Store,
    hub: AgentHub,
    agent_id: str,
    *,
    actor: str = "controller:operator",
    now: datetime | None = None,
) -> bool:
    """Revoke an agent in the DB and immediately close any active WebSocket session."""
    ts = now if now is not None else utc_now()
    found = False
    async with store.write() as session:
        agent = await session.get(Agent, agent_id)
        if agent is None:
            return False
        if agent.revoked_at is None:
            agent.revoked_at = ts
        session.add(
            AuditLog(
                id=uuid4().hex,
                actor=actor,
                entity_type="agent",
                entity_id=agent_id,
                event_type="agent_revoked",
                detail_json={"revoked_at": agent.revoked_at.isoformat()},
                created_at=ts,
            )
        )
        found = True

    if found:
        await hub.disconnect_agent(agent_id, code=1008, reason="agent revoked")
    return found
