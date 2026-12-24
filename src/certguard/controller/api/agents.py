from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request, WebSocket, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from certguard.controller.agents.hub import AgentHub, hash_join_token
from certguard.controller.config import ControllerConfig
from certguard.controller.crypto import (
    AgentCA,
    AgentCAError,
    AgentCertVerificationError,
    InvalidCsrError,
    VerifiedAgentSession,
)
from certguard.controller.db.models import Agent, AgentJoinToken, AuditLog, utc_now
from certguard.controller.db.store import Store

router = APIRouter()


class EnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    join_token: str = Field(min_length=1)
    hostname: str = Field(min_length=1, max_length=255)
    csr_pem: str = Field(min_length=1)
    supported_adapters: list[str] = Field(default_factory=lambda: ["nginx"])


class EnrollResponse(BaseModel):
    agent_id: str
    client_cert_pem: str
    agent_ca_cert_pem: str
    cert_not_after: datetime


class ReenrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    csr_pem: str = Field(min_length=1)


class ReenrollResponse(BaseModel):
    agent_id: str
    client_cert_pem: str
    agent_ca_cert_pem: str
    cert_not_after: datetime


def extract_peer_cert_der(scope: Mapping[str, Any]) -> bytes | None:
    """Read the leaf peer DER certificate injected by the controller TLS protocol."""
    extensions = scope.get("extensions")
    if not isinstance(extensions, Mapping):
        return None
    tls_ext = extensions.get("tls")
    if not isinstance(tls_ext, Mapping):
        return None
    chain = tls_ext.get("client_cert_chain")
    if not isinstance(chain, (list, tuple)) or not chain:
        return None
    leaf = chain[0]
    if isinstance(leaf, bytes) and leaf:
        return leaf
    return None


async def _verify_active_agent(
    scope: Mapping[str, Any],
    *,
    store: Store,
    agent_ca: AgentCA,
    now: datetime,
) -> VerifiedAgentSession:
    der_cert = extract_peer_cert_der(scope)
    if der_cert is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="client mTLS certificate required",
        )
    try:
        verified = agent_ca.verify_session_cert(der_cert, now=now)
    except AgentCertVerificationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    async with store.read() as session:
        agent = await session.get(Agent, verified.agent_id)
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="unknown agent identity",
        )
    if agent.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="agent certificate has been revoked",
        )
    if agent.mtls_fingerprint != verified.fingerprint_sha256:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="agent certificate has been superseded",
        )
    return verified


@router.get("/api/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.post("/api/agents/enroll", response_model=EnrollResponse)
async def enroll_agent(payload: EnrollRequest, request: Request) -> EnrollResponse:
    store: Store = request.app.state.store
    agent_ca: AgentCA = request.app.state.agent_ca
    config: ControllerConfig = request.app.state.config
    now = utc_now()
    token_hash = hash_join_token(payload.join_token)

    async with store.read() as session:
        token_row = (
            await session.execute(
                select(AgentJoinToken).where(AgentJoinToken.token_hash == token_hash)
            )
        ).scalar_one_or_none()
    if token_row is None or token_row.consumed_at is not None or token_row.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid, expired, or already-used join token",
        )

    agent_id = uuid4().hex
    try:
        issued = agent_ca.sign_agent_csr(
            payload.csr_pem,
            agent_id,
            validity_days=config.agent_cert_validity_days,
            now=now,
        )
    except (InvalidCsrError, AgentCAError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    async with store.write() as session:
        locked_token = (
            await session.execute(
                select(AgentJoinToken).where(AgentJoinToken.token_hash == token_hash)
            )
        ).scalar_one_or_none()
        if (
            locked_token is None
            or locked_token.consumed_at is not None
            or locked_token.expires_at <= now
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="invalid, expired, or already-used join token",
            )
        session.add(
            Agent(
                id=agent_id,
                hostname=payload.hostname.strip(),
                mtls_fingerprint=issued.fingerprint_sha256,
                cert_not_after=issued.not_after,
                supported_adapters=list(dict.fromkeys(payload.supported_adapters)),
                created_at=now,
            )
        )
        await session.flush()
        locked_token.consumed_at = now
        locked_token.bound_agent_id = agent_id
        session.add(
            AuditLog(
                id=uuid4().hex,
                actor=f"agent:{agent_id}",
                entity_type="agent",
                entity_id=agent_id,
                event_type="agent_enrolled",
                detail_json={
                    "hostname": payload.hostname.strip(),
                    "mtls_fingerprint": issued.fingerprint_sha256,
                    "join_token_id": locked_token.id,
                    "cert_not_after": issued.not_after.isoformat(),
                },
                created_at=now,
            )
        )

    return EnrollResponse(
        agent_id=agent_id,
        client_cert_pem=issued.cert_pem.decode("ascii"),
        agent_ca_cert_pem=agent_ca.export_ca_cert_pem().decode("ascii"),
        cert_not_after=issued.not_after,
    )


@router.post("/api/agents/reenroll", response_model=ReenrollResponse)
async def reenroll_agent(payload: ReenrollRequest, request: Request) -> ReenrollResponse:
    store: Store = request.app.state.store
    agent_ca: AgentCA = request.app.state.agent_ca
    config: ControllerConfig = request.app.state.config
    now = utc_now()

    verified = await _verify_active_agent(
        request.scope,
        store=store,
        agent_ca=agent_ca,
        now=now,
    )
    try:
        issued = agent_ca.sign_agent_csr(
            payload.csr_pem,
            verified.agent_id,
            validity_days=config.agent_cert_validity_days,
            now=now,
        )
    except (InvalidCsrError, AgentCAError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    async with store.write() as session:
        agent = await session.get(Agent, verified.agent_id)
        if agent is None or agent.revoked_at is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="agent certificate has been revoked",
            )
        if agent.mtls_fingerprint != verified.fingerprint_sha256:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="agent certificate has been superseded",
            )
        previous_fp = agent.mtls_fingerprint
        agent.mtls_fingerprint = issued.fingerprint_sha256
        agent.cert_not_after = issued.not_after
        session.add(
            AuditLog(
                id=uuid4().hex,
                actor=f"agent:{verified.agent_id}",
                entity_type="agent",
                entity_id=verified.agent_id,
                event_type="agent_reenrolled",
                detail_json={
                    "previous_fingerprint": previous_fp,
                    "new_fingerprint": issued.fingerprint_sha256,
                    "cert_not_after": issued.not_after.isoformat(),
                },
                created_at=now,
            )
        )

    return ReenrollResponse(
        agent_id=verified.agent_id,
        client_cert_pem=issued.cert_pem.decode("ascii"),
        agent_ca_cert_pem=agent_ca.export_ca_cert_pem().decode("ascii"),
        cert_not_after=issued.not_after,
    )


@router.websocket("/api/agents/ws")
async def agent_websocket(websocket: WebSocket) -> None:
    store: Store = websocket.app.state.store
    agent_ca: AgentCA = websocket.app.state.agent_ca
    hub: AgentHub = websocket.app.state.hub
    now = utc_now()

    try:
        verified = await _verify_active_agent(
            websocket.scope,
            store=store,
            agent_ca=agent_ca,
            now=now,
        )
    except HTTPException as exc:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason=str(exc.detail))
        return

    await websocket.accept()
    await hub.handle_connection(
        verified.agent_id,
        verified.fingerprint_sha256,
        websocket,
    )
