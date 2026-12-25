from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import re
import shlex
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from certguard.controller.acme.ratelimit import (
    DEFAULT_MAX_CERTIFICATES,
    DEFAULT_WINDOW,
    compute_identifiers_hash,
    normalize_identifiers,
)
from certguard.controller.agents.hub import AgentHub, create_join_token, revoke_agent
from certguard.controller.agents.sync import _derive_revision
from certguard.controller.config import ControllerConfig
from certguard.controller.db.models import (
    Agent,
    AgentJoinToken,
    AuditLog,
    CertificatePolicy,
    CertificateRequest,
    Challenge,
    ControllerSettings,
    IssuedCert,
    Order,
    RateLimitBucket,
    ServerCertificateInstance,
    utc_now,
)
from certguard.controller.db.store import Store
from certguard.controller.dns.solver import DnsConfigError, validate_dns_hostname
from certguard.controller.loops.issuance import IssuanceLoop
from certguard.controller.projections import (
    AUDIT_EVENT_CLASSIFICATIONS,
    AppliedDeploymentOutcome,
    AuditCategory,
    AuditEventLike,
    AuditTone,
    DeploymentOutcome,
    DeploymentProjection,
    IssuanceStatus,
    LifecycleStepId,
    LifecycleStepState,
    RateLimitEntryLike,
    classify_audit_event,
    derive_delegated_cname_target,
    derive_deployment_outcome,
    derive_issuance_status,
    derive_lifecycle_steps,
    summarize_audit_event,
    summarize_rate_limit_bucket,
)
from certguard.protocol.messages import KeyAlgorithm

router = APIRouter(prefix="/api")

_OPERATOR_ACTOR = "controller:operator"
_REQUEST_STATUS_EVENTS: tuple[str, ...] = (
    "rate_limit_blocked",
    "caa_preflight_blocked",
    "caa_preflight_failed",
    "order_create_failed",
    "reconciliation_failed",
    "csr_accepted",
)


class _StrictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AuditLogDto(BaseModel):
    id: str
    created_at: datetime
    actor: str
    entity_type: str
    entity_id: str
    instance_id: str | None
    domain: str | None
    event_type: str
    category: AuditCategory
    outcome_label: str
    deployment_outcome: DeploymentOutcome | None
    is_exception: bool
    tone: AuditTone
    summary: str
    detail_json: dict[str, Any]


class AuditCountsDto(BaseModel):
    all: int
    exceptions: int
    fencing: int
    override: int
    acme: int
    deployment: int
    agent: int
    config: int


class AuditLogPageDto(BaseModel):
    items: list[AuditLogDto]
    next_cursor: str | None
    counts: AuditCountsDto


class LifecycleStepDto(BaseModel):
    id: LifecycleStepId
    label: str
    short_label: str
    state: LifecycleStepState
    timestamp: datetime | None
    detail: str


class RateLimitEntryDto(BaseModel):
    id: str
    issued_at: datetime
    order_id: str | None
    ari_exempt: bool
    operator_override: bool


class RateLimitStatusDto(BaseModel):
    identifiers_hash: str
    ca_environment: str
    used_count: int
    limit: int
    window_days: int
    retry_after_at: datetime | None
    blocked: bool
    override_enabled: bool
    override_by: str | None
    override_granted_at: datetime | None
    entries: list[RateLimitEntryDto]


class OrderSummaryDto(BaseModel):
    id: str
    order_url: str
    status: str
    replaces_cert_id: str | None
    expires_at: datetime | None
    created_at: datetime


class ChallengeSummaryDto(BaseModel):
    id: str
    identifier: str
    challenge_type: str
    dns_record_name: str
    dns_record_value: str
    status: str
    last_error: str | None
    created_at: datetime


class CertificateSummaryDto(BaseModel):
    id: str
    policy_id: str
    primary_domain: str
    identifiers: list[str]
    ca_environment: str
    agent_id: str
    agent_hostname: str
    agent_status: Literal["online", "offline", "revoked"]
    adapter: str
    listen_address: str
    listen_port: int
    sni_hostname: str
    desired_generation: int
    observed_generation: int
    deployment_epoch: int
    last_attempted_epoch: int
    observed_revision: str | None
    latest_issued_revision: str | None
    has_pending_csr: bool
    issuance_status: IssuanceStatus
    deployment_outcome: AppliedDeploymentOutcome | None
    last_skipped_stale_at: datetime | None
    observed_fingerprint_sha256: str | None
    latest_issued_fingerprint_sha256: str | None
    not_after: datetime | None
    last_error: str | None
    updated_at: datetime


class CertificateDetailDto(CertificateSummaryDto):
    delegated_cname_target: str
    challenge_method: str
    key_algorithm: KeyAlgorithm
    rekey: bool
    caa_check_enabled: bool
    ari_window_start: datetime | None
    ari_window_end: datetime | None
    ari_next_check_at: datetime | None
    ari_explanation_url: str | None
    order: OrderSummaryDto | None
    challenges: list[ChallengeSummaryDto]
    last_deployment_logs: str | None
    lifecycle: list[LifecycleStepDto]
    rate_limit: RateLimitStatusDto
    audit_events: list[AuditLogDto]


class CertificateListResponse(BaseModel):
    server_time: datetime
    items: list[CertificateSummaryDto]


class PolicyDto(BaseModel):
    id: str
    identifiers: list[str]
    ca_environment: str
    challenge_method: str
    delegated_cname_target: str
    key_algorithm: KeyAlgorithm
    rekey: bool
    caa_check_enabled: bool
    created_at: datetime
    updated_at: datetime


class PolicyCreateRequest(_StrictRequest):
    identifiers: list[str] = Field(min_length=1)
    ca_environment: str = Field(min_length=1, max_length=64)
    delegated_cname_target: str | None = Field(default=None, min_length=1, max_length=255)
    key_algorithm: KeyAlgorithm = "ecdsa-p256"
    rekey: bool = True
    caa_check_enabled: bool | None = None

    @field_validator("identifiers")
    @classmethod
    def _clean_identifiers(cls, value: list[str]) -> list[str]:
        normalized = list(normalize_identifiers(value))
        try:
            return [
                validate_dns_hostname(item, field_name="identifier", allow_wildcard=True)
                for item in normalized
            ]
        except DnsConfigError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("ca_environment")
    @classmethod
    def _clean_ca_env(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("ca_environment must not be blank")
        return cleaned

    @field_validator("delegated_cname_target")
    @classmethod
    def _clean_cname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return validate_dns_hostname(
                value,
                field_name="delegated_cname_target",
                allow_wildcard=False,
                allow_underscore_labels=True,
            )
        except DnsConfigError as exc:
            raise ValueError(str(exc)) from exc


class PolicyPatchRequest(_StrictRequest):
    identifiers: list[str] | None = Field(default=None, min_length=1)
    ca_environment: str | None = Field(default=None, min_length=1, max_length=64)
    delegated_cname_target: str | None = Field(default=None, min_length=1, max_length=255)
    key_algorithm: KeyAlgorithm | None = None
    rekey: bool | None = None
    caa_check_enabled: bool | None = None

    @model_validator(mode="before")
    @classmethod
    def _reject_non_nullable_nulls(cls, data: Any) -> Any:
        if isinstance(data, dict):
            for field in (
                "identifiers",
                "ca_environment",
                "delegated_cname_target",
                "key_algorithm",
                "rekey",
                "caa_check_enabled",
            ):
                if field in data and data[field] is None:
                    raise ValueError(f"{field} must not be null")
        return data

    @field_validator("identifiers")
    @classmethod
    def _clean_opt_identifiers(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        normalized = list(normalize_identifiers(value))
        try:
            return [
                validate_dns_hostname(item, field_name="identifier", allow_wildcard=True)
                for item in normalized
            ]
        except DnsConfigError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("ca_environment")
    @classmethod
    def _clean_opt_ca_env(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("ca_environment must not be blank")
        return cleaned

    @field_validator("delegated_cname_target")
    @classmethod
    def _clean_opt_cname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return validate_dns_hostname(
                value,
                field_name="delegated_cname_target",
                allow_wildcard=False,
                allow_underscore_labels=True,
            )
        except DnsConfigError as exc:
            raise ValueError(str(exc)) from exc


class InstanceCreateRequest(_StrictRequest):
    policy_id: str = Field(min_length=1, max_length=64)
    agent_id: str = Field(min_length=1, max_length=64)
    listen_address: str = Field(default="127.0.0.1", min_length=1, max_length=255)
    listen_port: int = Field(default=443, ge=1, le=65535)
    sni_hostname: str = Field(min_length=1, max_length=255)
    adapter: str = Field(default="nginx", min_length=1, max_length=64)

    @field_validator("listen_address", "sni_hostname", "adapter")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("value must not be blank")
        return cleaned


class CertificateWithPolicyCreateRequest(_StrictRequest):
    policy: PolicyCreateRequest
    agent_id: str = Field(min_length=1, max_length=64)
    listen_address: str = Field(default="127.0.0.1", min_length=1, max_length=255)
    listen_port: int = Field(default=443, ge=1, le=65535)
    sni_hostname: str = Field(min_length=1, max_length=255)
    adapter: str = Field(default="nginx", min_length=1, max_length=64)

    @field_validator("listen_address", "sni_hostname", "adapter")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("value must not be blank")
        return cleaned


class RetryDeployResponse(BaseModel):
    instance_id: str
    deployment_epoch: int
    notified: bool


class RateLimitOverrideRequest(_StrictRequest):
    enabled: bool


class AgentDto(BaseModel):
    id: str
    hostname: str
    status: Literal["online", "offline", "revoked"]
    last_heartbeat_at: datetime | None
    cert_not_after: datetime
    revoked_at: datetime | None
    supported_adapters: list[str]
    instance_count: int
    created_at: datetime


class JoinTokenSummaryDto(BaseModel):
    id: str
    expires_at: datetime
    consumed_at: datetime | None
    bound_agent_id: str | None
    created_at: datetime


class AgentListResponse(BaseModel):
    server_time: datetime
    agents: list[AgentDto]
    pending_tokens: list[JoinTokenSummaryDto]


class JoinTokenCreateRequest(_StrictRequest):
    ttl_seconds: int | None = Field(default=None, ge=60, le=86400)


class JoinTokenCreatedResponse(BaseModel):
    token_id: str
    join_token: str
    expires_at: datetime
    controller_url: str
    spki_pin_sha256: str | None
    install_command: str


class JoinTokenStatusDto(BaseModel):
    token_id: str
    expires_at: datetime
    consumed_at: datetime | None
    bound_agent_id: str | None
    agent_connected: bool


class OverviewKpisDto(BaseModel):
    active_certificates: int
    verified_deployments: int
    skipped_stale_instances: int
    upcoming_renewals: int
    renewing_count: int
    pending_dns_count: int
    rate_limited_count: int
    failed_deployments: int
    rolled_back_count: int
    rejected_validation_count: int
    offline_agents: int


class OutcomeCountsDto(BaseModel):
    verified: int
    rolled_back: int
    rejected_validation: int
    skipped_stale: int
    pending: int


class OverviewResponse(BaseModel):
    server_time: datetime
    kpis: OverviewKpisDto
    outcome_counts: OutcomeCountsDto
    attention_instances: list[CertificateSummaryDto]
    recent_activity: list[AuditLogDto]
    agents: list[AgentDto]


@dataclass(slots=True)
class _InstanceBundle:
    instance: ServerCertificateInstance
    policy: CertificatePolicy
    agent: Agent
    latest_request: CertificateRequest | None
    latest_order: Order | None
    challenges: list[Challenge]
    issued_for_request: IssuedCert | None
    latest_issued: tuple[IssuedCert, int] | None
    latest_request_event: str | None
    deployment: DeploymentProjection
    issuance_status: IssuanceStatus


def _agent_status(agent: Agent, connected_ids: frozenset[str]) -> Literal["online", "offline", "revoked"]:
    if agent.revoked_at is not None:
        return "revoked"
    if agent.id in connected_ids:
        return "online"
    return "offline"


def _primary_domain(policy: CertificatePolicy, instance: ServerCertificateInstance) -> str:
    if policy.identifiers:
        return policy.identifiers[0]
    return instance.sni_hostname


def _key_algo_literal(raw: str) -> KeyAlgorithm:
    return "rsa-2048" if raw == "rsa-2048" else "ecdsa-p256"


def _compute_controller_spki_pin(config: ControllerConfig) -> str | None:
    if config.tls_cert_path is None or not config.tls_cert_path.is_file():
        return None
    pem = config.tls_cert_path.read_bytes()
    cert = x509.load_pem_x509_certificate(pem)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki).hexdigest()


def _build_summary_dto(
    bundle: _InstanceBundle,
    connected_ids: frozenset[str],
) -> CertificateSummaryDto:
    inst = bundle.instance
    pol = bundle.policy
    latest_cert = bundle.latest_issued[0] if bundle.latest_issued is not None else None
    latest_gen = bundle.latest_issued[1] if bundle.latest_issued is not None else None
    latest_rev = (
        _derive_revision(latest_gen, latest_cert.leaf_fingerprint_sha256)
        if latest_cert is not None and latest_gen is not None
        else None
    )
    return CertificateSummaryDto(
        id=inst.id,
        policy_id=pol.id,
        primary_domain=_primary_domain(pol, inst),
        identifiers=list(pol.identifiers),
        ca_environment=pol.ca_environment,
        agent_id=bundle.agent.id,
        agent_hostname=bundle.agent.hostname,
        agent_status=_agent_status(bundle.agent, connected_ids),
        adapter=inst.adapter,
        listen_address=inst.listen_address,
        listen_port=inst.listen_port,
        sni_hostname=inst.sni_hostname,
        desired_generation=inst.desired_generation,
        observed_generation=inst.observed_generation,
        deployment_epoch=inst.deployment_epoch,
        last_attempted_epoch=inst.last_attempted_epoch,
        observed_revision=inst.observed_revision,
        latest_issued_revision=latest_rev,
        has_pending_csr=bundle.latest_request is None,
        issuance_status=bundle.issuance_status,
        deployment_outcome=bundle.deployment.outcome,
        last_skipped_stale_at=bundle.deployment.last_skipped_stale_at,
        observed_fingerprint_sha256=inst.observed_fingerprint_sha256,
        latest_issued_fingerprint_sha256=(
            latest_cert.leaf_fingerprint_sha256 if latest_cert is not None else None
        ),
        not_after=latest_cert.not_after if latest_cert is not None else None,
        last_error=inst.last_error,
        updated_at=inst.updated_at,
    )


async def _load_instance_bundles(
    session: AsyncSession,
    *,
    instance_id: str | None = None,
    preloaded_agents: Mapping[str, Agent] | None = None,
) -> list[_InstanceBundle]:
    stmt = select(ServerCertificateInstance).order_by(ServerCertificateInstance.id.asc())
    if instance_id is not None:
        stmt = stmt.where(ServerCertificateInstance.id == instance_id)
    instances = list((await session.execute(stmt)).scalars().all())
    if not instances:
        return []

    instance_ids = [inst.id for inst in instances]
    policy_ids = list({inst.policy_id for inst in instances})
    agent_ids = list({inst.agent_id for inst in instances})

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
    if preloaded_agents is not None:
        agents = dict(preloaded_agents)
    else:
        agents = {
            ag.id: ag
            for ag in (
                await session.execute(select(Agent).where(Agent.id.in_(agent_ids)))
            )
            .scalars()
            .all()
        }

    requests_by_key: dict[tuple[str, int], CertificateRequest] = {}
    req_rows = (
        await session.execute(
            select(CertificateRequest)
            .where(CertificateRequest.instance_id.in_(instance_ids))
            .order_by(CertificateRequest.created_at.desc(), CertificateRequest.id.desc())
        )
    ).scalars().all()
    for req in req_rows:
        key = (req.instance_id, req.generation)
        if key not in requests_by_key:
            requests_by_key[key] = req

    desired_req_ids = [
        requests_by_key[(inst.id, inst.desired_generation)].id
        for inst in instances
        if (inst.id, inst.desired_generation) in requests_by_key
    ]

    latest_order_by_req: dict[str, Order] = {}
    if desired_req_ids:
        order_rows = (
            await session.execute(
                select(Order)
                .where(Order.request_id.in_(desired_req_ids))
                .order_by(Order.created_at.desc(), Order.id.desc())
            )
        ).scalars().all()
        for order in order_rows:
            if order.request_id not in latest_order_by_req:
                latest_order_by_req[order.request_id] = order

    order_ids = [ord_row.id for ord_row in latest_order_by_req.values()]
    challenges_by_order: dict[str, list[Challenge]] = {}
    if order_ids:
        ch_rows = (
            await session.execute(
                select(Challenge)
                .where(Challenge.order_id.in_(order_ids))
                .order_by(Challenge.identifier.asc(), Challenge.created_at.asc())
            )
        ).scalars().all()
        for ch in ch_rows:
            challenges_by_order.setdefault(ch.order_id, []).append(ch)

    latest_issued_by_inst: dict[str, tuple[IssuedCert, int]] = {}
    issued_by_order: dict[str, IssuedCert] = {}
    cert_rows = (
        await session.execute(
            select(IssuedCert, CertificateRequest.generation)
            .join(Order, IssuedCert.order_id == Order.id)
            .join(CertificateRequest, Order.request_id == CertificateRequest.id)
            .where(IssuedCert.instance_id.in_(instance_ids))
            .order_by(
                CertificateRequest.generation.desc(),
                IssuedCert.created_at.desc(),
                IssuedCert.id.desc(),
            )
        )
    ).all()
    for cert, req_gen in cert_rows:
        issued_by_order[cert.order_id] = cert
        if cert.instance_id not in latest_issued_by_inst:
            latest_issued_by_inst[cert.instance_id] = (cert, int(req_gen))

    applied_epoch_expr = func.coalesce(
        func.json_extract(AuditLog.detail_json, "$.deployment_epoch"),
        -1,
    )
    applied_rn = (
        func.row_number()
        .over(
            partition_by=AuditLog.entity_id,
            order_by=(
                AuditLog.created_at.desc(),
                applied_epoch_expr.desc(),
                AuditLog.id.desc(),
            ),
        )
        .label("rn")
    )
    applied_subq = (
        select(AuditLog.id.label("aid"), applied_rn)
        .where(
            AuditLog.entity_type == "server_certificate_instance",
            AuditLog.entity_id.in_(instance_ids),
            AuditLog.event_type.in_(
                ("deployment_verified", "deployment_rolled_back", "deployment_rejected_validation")
            ),
        )
        .subquery()
    )
    stale_rn = (
        func.row_number()
        .over(
            partition_by=AuditLog.entity_id,
            order_by=(AuditLog.created_at.desc(), AuditLog.id.desc()),
        )
        .label("rn")
    )
    stale_subq = (
        select(AuditLog.id.label("aid"), stale_rn)
        .where(
            AuditLog.entity_type == "server_certificate_instance",
            AuditLog.entity_id.in_(instance_ids),
            AuditLog.event_type.in_(
                ("deployment_skipped_stale", "deployment_report_stale_ignored")
            ),
        )
        .subquery()
    )
    audit_id_union = (
        select(applied_subq.c.aid)
        .where(applied_subq.c.rn == 1)
        .union(select(stale_subq.c.aid).where(stale_subq.c.rn == 1))
    )
    deploy_rows = (
        await session.execute(
            select(AuditLog)
            .where(AuditLog.id.in_(audit_id_union))
            .order_by(AuditLog.created_at.desc(), applied_epoch_expr.desc(), AuditLog.id.desc())
        )
    ).scalars().all()
    req_event_rows = (
        (
            await session.execute(
                select(AuditLog)
                .where(
                    AuditLog.entity_type == "server_certificate_instance",
                    AuditLog.entity_id.in_(instance_ids),
                    AuditLog.event_type.in_(_REQUEST_STATUS_EVENTS),
                )
                .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            )
        )
        .scalars()
        .all()
        if desired_req_ids
        else []
    )
    deploy_events_by_inst: dict[str, list[AuditEventLike]] = {}
    for row in deploy_rows:
        deploy_events_by_inst.setdefault(row.entity_id, []).append(
            AuditEventLike(
                event_type=row.event_type,
                created_at=row.created_at,
                detail_json=row.detail_json,
            )
        )
    latest_req_event_by_req_id: dict[str, str] = {}
    latest_req_event_key: dict[str, tuple[datetime, int, str]] = {}
    for row in req_event_rows:
        req_id = row.detail_json.get("request_id")
        if not isinstance(req_id, str):
            continue
        ts_utc = (
            row.created_at.replace(tzinfo=UTC)
            if row.created_at.tzinfo is None
            else row.created_at.astimezone(UTC)
        )
        priority = 0 if row.event_type == "csr_accepted" else 1
        sort_key = (ts_utc, priority, row.id)
        prev_key = latest_req_event_key.get(req_id)
        if prev_key is None or sort_key > prev_key:
            latest_req_event_key[req_id] = sort_key
            latest_req_event_by_req_id[req_id] = row.event_type

    bundles: list[_InstanceBundle] = []
    for inst in instances:
        pol = policies.get(inst.policy_id)
        ag = agents.get(inst.agent_id)
        if pol is None or ag is None:
            continue
        latest_req = requests_by_key.get((inst.id, inst.desired_generation))
        latest_order = (
            latest_order_by_req.get(latest_req.id) if latest_req is not None else None
        )
        challenges = (
            challenges_by_order.get(latest_order.id, [])
            if latest_order is not None
            else []
        )
        issued_for_req = (
            issued_by_order.get(latest_order.id) if latest_order is not None else None
        )
        latest_issued = latest_issued_by_inst.get(inst.id)
        latest_req_event = (
            latest_req_event_by_req_id.get(latest_req.id)
            if latest_req is not None
            else None
        )
        deployment = derive_deployment_outcome(deploy_events_by_inst.get(inst.id, ()))
        issuance_status = derive_issuance_status(
            has_issued_for_request=issued_for_req is not None,
            has_any_issued_cert=latest_issued is not None,
            order_status=latest_order.status if latest_order is not None else None,
            challenge_statuses=[c.status for c in challenges],
            latest_request_event_type=latest_req_event,
        )
        bundles.append(
            _InstanceBundle(
                instance=inst,
                policy=pol,
                agent=ag,
                latest_request=latest_req,
                latest_order=latest_order,
                challenges=challenges,
                issued_for_request=issued_for_req,
                latest_issued=latest_issued,
                latest_request_event=latest_req_event,
                deployment=deployment,
                issuance_status=issuance_status,
            )
        )
    return bundles


async def _resolve_audit_dtos(
    session: AsyncSession,
    rows: Sequence[AuditLog],
    *,
    known_inst_domains: Mapping[str, str] | None = None,
    known_agent_hosts: Mapping[str, str] | None = None,
) -> list[AuditLogDto]:
    if not rows:
        return []

    candidate_inst_ids: set[str] = set()
    candidate_order_ids: set[str] = set()
    candidate_agent_ids: set[str] = set()
    for row in rows:
        detail = row.detail_json
        if row.entity_type == "server_certificate_instance":
            candidate_inst_ids.add(row.entity_id)
        elif row.entity_type == "order":
            candidate_order_ids.add(row.entity_id)
        elif row.entity_type == "agent":
            candidate_agent_ids.add(row.entity_id)
        inst_ref = detail.get("instance_id")
        if isinstance(inst_ref, str):
            candidate_inst_ids.add(inst_ref)
        ord_ref = detail.get("order_id")
        if isinstance(ord_ref, str):
            candidate_order_ids.add(ord_ref)

    order_to_inst: dict[str, str] = {}
    if candidate_order_ids:
        order_inst_rows = (
            await session.execute(
                select(Order.id, CertificateRequest.instance_id)
                .join(CertificateRequest, Order.request_id == CertificateRequest.id)
                .where(Order.id.in_(candidate_order_ids))
            )
        ).all()
        for oid, iid in order_inst_rows:
            order_to_inst[oid] = iid
            candidate_inst_ids.add(iid)

    inst_domains: dict[str, str] = dict(known_inst_domains) if known_inst_domains else {}
    missing_inst_ids = candidate_inst_ids - set(inst_domains)
    if missing_inst_ids:
        inst_rows = (
            await session.execute(
                select(ServerCertificateInstance.id, ServerCertificateInstance.sni_hostname, CertificatePolicy.identifiers)
                .join(CertificatePolicy, ServerCertificateInstance.policy_id == CertificatePolicy.id)
                .where(ServerCertificateInstance.id.in_(missing_inst_ids))
            )
        ).all()
        for iid, sni, idents in inst_rows:
            inst_domains[iid] = idents[0] if isinstance(idents, list) and idents else sni

    agent_hosts: dict[str, str] = dict(known_agent_hosts) if known_agent_hosts else {}
    missing_agent_ids = candidate_agent_ids - set(agent_hosts)
    if missing_agent_ids:
        ag_rows = (
            await session.execute(
                select(Agent.id, Agent.hostname).where(Agent.id.in_(missing_agent_ids))
            )
        ).all()
        for aid, host in ag_rows:
            agent_hosts[aid] = host

    dtos: list[AuditLogDto] = []
    for row in rows:
        detail = row.detail_json if isinstance(row.detail_json, dict) else {}
        inst_id: str | None = None
        if row.entity_type == "server_certificate_instance":
            inst_id = row.entity_id
        elif isinstance(detail.get("instance_id"), str):
            inst_id = str(detail["instance_id"])
        elif row.entity_type == "order":
            inst_id = order_to_inst.get(row.entity_id)
        elif isinstance(detail.get("order_id"), str):
            inst_id = order_to_inst.get(str(detail["order_id"]))

        domain: str | None = None
        if inst_id is not None:
            domain = inst_domains.get(inst_id)
        if domain is None and row.entity_type == "agent":
            raw_host = detail.get("hostname")
            domain = raw_host if isinstance(raw_host, str) else agent_hosts.get(row.entity_id)
        if domain is None and row.entity_type == "controller_settings":
            domain = "controller"
        if domain is None and row.entity_type == "agent_join_token":
            domain = "join-token"

        cls = classify_audit_event(row.event_type)
        dtos.append(
            AuditLogDto(
                id=row.id,
                created_at=row.created_at,
                actor=row.actor,
                entity_type=row.entity_type,
                entity_id=row.entity_id,
                instance_id=inst_id,
                domain=domain,
                event_type=row.event_type,
                category=cls.category,
                outcome_label=cls.outcome_label,
                deployment_outcome=cls.deployment_outcome,
                is_exception=cls.is_exception,
                tone=cls.tone,
                summary=summarize_audit_event(row.event_type, detail),
                detail_json=detail,
            )
        )
    return dtos


def _encode_cursor(created_at: datetime, row_id: str) -> str:
    payload = json.dumps(
        {"ts": created_at.astimezone(UTC).isoformat(), "id": row_id},
        separators=(",", ":"),
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _decode_cursor(raw: str) -> tuple[datetime, str]:
    padded = raw + ("=" * ((4 - len(raw) % 4) % 4))
    try:
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if not isinstance(data, dict):
            raise TypeError("cursor must be object")
        ts = datetime.fromisoformat(str(data["ts"]))
        if ts.tzinfo is None or ts.utcoffset() is None:
            raise ValueError("cursor timestamp missing offset")
        row_id = data["id"]
        if not isinstance(row_id, str) or not row_id:
            raise ValueError("cursor id missing")
        return ts.astimezone(UTC), row_id
    except (ValueError, TypeError, KeyError, binascii.Error, UnicodeDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"invalid pagination cursor: {exc}",
        ) from exc


def _policy_dto(policy: CertificatePolicy) -> PolicyDto:
    return PolicyDto(
        id=policy.id,
        identifiers=list(policy.identifiers),
        ca_environment=policy.ca_environment,
        challenge_method=policy.challenge_method,
        delegated_cname_target=policy.delegated_cname_target,
        key_algorithm=_key_algo_literal(policy.key_algorithm),
        rekey=policy.rekey,
        caa_check_enabled=policy.caa_check_enabled,
        created_at=policy.created_at,
        updated_at=policy.updated_at,
    )


def _agent_dtos(
    agents: Sequence[Agent],
    counts_by_agent: Mapping[str, int],
    connected_ids: frozenset[str],
) -> list[AgentDto]:
    return [
        AgentDto(
            id=ag.id,
            hostname=ag.hostname,
            status=_agent_status(ag, connected_ids),
            last_heartbeat_at=ag.last_heartbeat_at,
            cert_not_after=ag.cert_not_after,
            revoked_at=ag.revoked_at,
            supported_adapters=list(ag.supported_adapters),
            instance_count=counts_by_agent.get(ag.id, 0),
            created_at=ag.created_at,
        )
        for ag in agents
    ]


def _rate_limit_dto(
    policy: CertificatePolicy,
    buckets: Sequence[RateLimitBucket],
    latest_request: CertificateRequest | None,
    now: datetime,
) -> RateLimitStatusDto:
    summary = summarize_rate_limit_bucket(
        identifiers_hash=compute_identifiers_hash(policy.identifiers),
        ca_environment=policy.ca_environment,
        buckets=[
            RateLimitEntryLike(
                id=b.id,
                issued_at=b.issued_at,
                order_id=b.order_id,
                ari_exempt=b.ari_exempt,
                operator_override=b.operator_override,
            )
            for b in buckets
        ],
        latest_request_override_at=(
            latest_request.rate_limit_override_granted_at
            if latest_request is not None
            else None
        ),
        latest_request_override_actor=(
            latest_request.rate_limit_override_actor
            if latest_request is not None
            else None
        ),
        now=now,
        limit=DEFAULT_MAX_CERTIFICATES,
    )
    return RateLimitStatusDto(
        identifiers_hash=summary.identifiers_hash,
        ca_environment=summary.ca_environment,
        used_count=summary.used_count,
        limit=summary.limit,
        window_days=summary.window_days,
        retry_after_at=summary.retry_after_at,
        blocked=summary.blocked,
        override_enabled=summary.override_enabled,
        override_by=summary.override_by,
        override_granted_at=summary.override_granted_at,
        entries=[
            RateLimitEntryDto(
                id=e.id,
                issued_at=e.issued_at,
                order_id=e.order_id,
                ari_exempt=e.ari_exempt,
                operator_override=e.operator_override,
            )
            for e in summary.entries
        ],
    )


def _needs_attention(item: CertificateSummaryDto) -> bool:
    return (
        item.deployment_outcome in {"rolled_back", "rejected_validation"}
        or item.issuance_status in {"rate_limited", "failed"}
    )


@router.get("/overview", response_model=OverviewResponse)
async def get_overview(request: Request) -> OverviewResponse:
    store: Store = request.app.state.store
    hub: AgentHub = request.app.state.hub
    now = utc_now()
    connected_ids = hub.connected_agent_ids()

    async with store.read() as session:
        agents = list(
            (await session.execute(select(Agent).order_by(Agent.hostname.asc()))).scalars().all()
        )
        bundles = await _load_instance_bundles(
            session,
            preloaded_agents={ag.id: ag for ag in agents},
        )
        recent_rows = list(
            (
                await session.execute(
                    select(AuditLog)
                    .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
                    .limit(20)
                )
            )
            .scalars()
            .all()
        )
        recent_activity = await _resolve_audit_dtos(
            session,
            recent_rows,
            known_inst_domains={
                b.instance.id: _primary_domain(b.policy, b.instance) for b in bundles
            },
            known_agent_hosts={ag.id: ag.hostname for ag in agents},
        )

    summaries = [_build_summary_dto(b, connected_ids) for b in bundles]
    counts_by_agent: dict[str, int] = {}
    for item in summaries:
        counts_by_agent[item.agent_id] = counts_by_agent.get(item.agent_id, 0) + 1
    agent_dtos = _agent_dtos(agents, counts_by_agent, connected_ids)

    verified = sum(1 for s in summaries if s.deployment_outcome == "verified")
    rolled_back = sum(1 for s in summaries if s.deployment_outcome == "rolled_back")
    rejected = sum(1 for s in summaries if s.deployment_outcome == "rejected_validation")
    pending_deploy = sum(1 for s in summaries if s.deployment_outcome is None)
    skipped_stale_instances = sum(
        1 for s in summaries if s.last_skipped_stale_at is not None
    )
    renewing = sum(1 for s in summaries if s.issuance_status == "renewing")
    pending_dns = sum(1 for s in summaries if s.issuance_status == "pending_dns")
    rate_limited = sum(1 for s in summaries if s.issuance_status == "rate_limited")
    expiring_soon = sum(
        1
        for s in summaries
        if s.not_after is not None and s.not_after <= now + timedelta(days=14)
    )
    upcoming_renewals = sum(
        1
        for s in summaries
        if s.issuance_status in {"renewing", "pending_dns", "rate_limited"}
        or (s.not_after is not None and s.not_after <= now + timedelta(days=14))
    )
    offline_agents = sum(1 for ag in agent_dtos if ag.status == "offline")
    attention = [s for s in summaries if _needs_attention(s)]
    _ = expiring_soon

    return OverviewResponse(
        server_time=now,
        kpis=OverviewKpisDto(
            active_certificates=len(summaries),
            verified_deployments=verified,
            skipped_stale_instances=skipped_stale_instances,
            upcoming_renewals=upcoming_renewals,
            renewing_count=renewing,
            pending_dns_count=pending_dns,
            rate_limited_count=rate_limited,
            failed_deployments=rolled_back + rejected,
            rolled_back_count=rolled_back,
            rejected_validation_count=rejected,
            offline_agents=offline_agents,
        ),
        outcome_counts=OutcomeCountsDto(
            verified=verified,
            rolled_back=rolled_back,
            rejected_validation=rejected,
            skipped_stale=skipped_stale_instances,
            pending=pending_deploy,
        ),
        attention_instances=attention,
        recent_activity=recent_activity,
        agents=agent_dtos,
    )


@router.get("/certificates", response_model=CertificateListResponse)
async def list_certificates(
    request: Request,
    q: str = "",
    filter: Literal["all", "attention", "renewing"] = "all",
) -> CertificateListResponse:
    store: Store = request.app.state.store
    hub: AgentHub = request.app.state.hub
    now = utc_now()
    connected_ids = hub.connected_agent_ids()

    async with store.read() as session:
        bundles = await _load_instance_bundles(session)

    items = [_build_summary_dto(b, connected_ids) for b in bundles]
    needle = q.strip().lower()
    filtered: list[CertificateSummaryDto] = []
    for item in items:
        if filter == "attention" and not _needs_attention(item):
            continue
        if filter == "renewing" and item.issuance_status not in {
            "renewing",
            "pending_dns",
            "awaiting_csr",
        }:
            continue
        if needle and not any(
            needle in field.lower()
            for field in (
                item.primary_domain,
                item.id,
                item.agent_hostname,
                item.issuance_status,
                item.deployment_outcome or "pending",
                *item.identifiers,
            )
        ):
            continue
        filtered.append(item)

    return CertificateListResponse(server_time=now, items=filtered)


async def _load_certificate_detail(
    session: AsyncSession,
    hub: AgentHub,
    instance_id: str,
    now: datetime,
) -> CertificateDetailDto:
    bundles = await _load_instance_bundles(session, instance_id=instance_id)
    if not bundles:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="certificate instance not found",
        )
    bundle = bundles[0]
    inst = bundle.instance
    pol = bundle.policy
    ident_hash = compute_identifiers_hash(pol.identifiers)
    cutoff = now - DEFAULT_WINDOW
    buckets = list(
        (
            await session.execute(
                select(RateLimitBucket)
                .where(
                    RateLimitBucket.identifiers_hash == ident_hash,
                    RateLimitBucket.ca_environment == pol.ca_environment,
                    RateLimitBucket.issued_at > cutoff,
                )
                .order_by(RateLimitBucket.issued_at.asc())
            )
        )
        .scalars()
        .all()
    )

    all_req_ids = list(
        (
            await session.execute(
                select(CertificateRequest.id).where(CertificateRequest.instance_id == inst.id)
            )
        )
        .scalars()
        .all()
    )
    all_order_ids: list[str] = []
    if all_req_ids:
        all_order_ids = list(
            (
                await session.execute(
                    select(Order.id).where(Order.request_id.in_(all_req_ids))
                )
            )
            .scalars()
            .all()
        )
    clauses = [
        and_(
            AuditLog.entity_type == "server_certificate_instance",
            AuditLog.entity_id == inst.id,
        ),
        AuditLog.detail_json["instance_id"].as_string() == inst.id,
    ]
    if all_order_ids:
        clauses.append(
            and_(AuditLog.entity_type == "order", AuditLog.entity_id.in_(all_order_ids))
        )
    audit_rows = list(
        (
            await session.execute(
                select(AuditLog)
                .where(or_(*clauses))
                .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
                .limit(50)
            )
        )
        .scalars()
        .all()
    )
    audit_dtos = await _resolve_audit_dtos(session, audit_rows)

    summary = _build_summary_dto(bundle, hub.connected_agent_ids())
    latest_cert = bundle.latest_issued[0] if bundle.latest_issued is not None else None
    lifecycle = derive_lifecycle_steps(
        desired_generation=inst.desired_generation,
        csr_created_at=bundle.latest_request.created_at if bundle.latest_request else None,
        order_status=bundle.latest_order.status if bundle.latest_order else None,
        challenge_statuses=[c.status for c in bundle.challenges],
        issued_at=(
            bundle.issued_for_request.created_at if bundle.issued_for_request else None
        ),
        issuance_status=bundle.issuance_status,
        deployment=bundle.deployment,
        last_error=inst.last_error,
        deployment_epoch=inst.deployment_epoch,
        last_attempted_epoch=inst.last_attempted_epoch,
    )

    return CertificateDetailDto(
        **summary.model_dump(),
        delegated_cname_target=pol.delegated_cname_target,
        challenge_method=pol.challenge_method,
        key_algorithm=_key_algo_literal(pol.key_algorithm),
        rekey=pol.rekey,
        caa_check_enabled=pol.caa_check_enabled,
        ari_window_start=latest_cert.ari_window_start if latest_cert else None,
        ari_window_end=latest_cert.ari_window_end if latest_cert else None,
        ari_next_check_at=latest_cert.ari_next_check_at if latest_cert else None,
        ari_explanation_url=latest_cert.ari_explanation_url if latest_cert else None,
        order=(
            OrderSummaryDto(
                id=bundle.latest_order.id,
                order_url=bundle.latest_order.order_url,
                status=bundle.latest_order.status,
                replaces_cert_id=bundle.latest_order.replaces_cert_id,
                expires_at=bundle.latest_order.expires_at,
                created_at=bundle.latest_order.created_at,
            )
            if bundle.latest_order is not None
            else None
        ),
        challenges=[
            ChallengeSummaryDto(
                id=c.id,
                identifier=c.identifier,
                challenge_type=c.challenge_type,
                dns_record_name=c.dns_record_name,
                dns_record_value=c.dns_record_value,
                status=c.status,
                last_error=c.last_error,
                created_at=c.created_at,
            )
            for c in bundle.challenges
        ],
        last_deployment_logs=bundle.deployment.last_deployment_logs,
        lifecycle=[
            LifecycleStepDto(
                id=step.id,
                label=step.label,
                short_label=step.short_label,
                state=step.state,
                timestamp=step.timestamp,
                detail=step.detail,
            )
            for step in lifecycle
        ],
        rate_limit=_rate_limit_dto(pol, buckets, bundle.latest_request, now),
        audit_events=audit_dtos,
    )


@router.get("/certificates/{instance_id}", response_model=CertificateDetailDto)
async def get_certificate_detail(instance_id: str, request: Request) -> CertificateDetailDto:
    store: Store = request.app.state.store
    hub: AgentHub = request.app.state.hub
    now = utc_now()
    async with store.read() as session:
        return await _load_certificate_detail(session, hub, instance_id, now)


async def _resolve_policy_defaults(
    session: AsyncSession,
    payload: PolicyCreateRequest,
) -> tuple[str, bool]:
    settings = await session.get(ControllerSettings, "default")
    caa_enabled = (
        payload.caa_check_enabled
        if payload.caa_check_enabled is not None
        else (settings.caa_preflight_default_enabled if settings is not None else True)
    )
    if payload.delegated_cname_target is not None:
        return payload.delegated_cname_target, caa_enabled
    rules = settings.delegated_cname_rules_json if settings is not None else []
    derived_targets: list[str] = []
    for ident in payload.identifiers:
        derived = derive_delegated_cname_target(ident, rules)
        if derived is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "delegated_cname_target is required when no delegated CNAME rule matches "
                    f"{ident!r}"
                ),
            )
        derived_targets.append(derived)
    primary_derived = derived_targets[0]
    try:
        return (
            validate_dns_hostname(
                primary_derived,
                field_name="delegated_cname_target",
                allow_wildcard=False,
                allow_underscore_labels=True,
            ),
            caa_enabled,
        )
    except DnsConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"derived delegated_cname_target is invalid ({exc}); specify delegated_cname_target explicitly",
        ) from exc


@router.post("/policies", response_model=PolicyDto, status_code=status.HTTP_201_CREATED)
async def create_policy(payload: PolicyCreateRequest, request: Request) -> PolicyDto:
    store: Store = request.app.state.store
    now = utc_now()
    policy_id = uuid4().hex
    async with store.write() as session:
        cname_target, caa_enabled = await _resolve_policy_defaults(session, payload)
        policy = CertificatePolicy(
            id=policy_id,
            identifiers=payload.identifiers,
            ca_environment=payload.ca_environment,
            challenge_method="dns-01",
            delegated_cname_target=cname_target,
            key_algorithm=payload.key_algorithm,
            rekey=payload.rekey,
            caa_check_enabled=caa_enabled,
            created_at=now,
            updated_at=now,
        )
        session.add(policy)
        session.add(
            AuditLog(
                id=uuid4().hex,
                actor=_OPERATOR_ACTOR,
                entity_type="certificate_policy",
                entity_id=policy_id,
                event_type="policy_created",
                detail_json={
                    "identifiers": payload.identifiers,
                    "ca_environment": payload.ca_environment,
                    "delegated_cname_target": cname_target,
                    "key_algorithm": payload.key_algorithm,
                    "rekey": payload.rekey,
                },
                created_at=now,
            )
        )
    return _policy_dto(policy)


@router.patch("/policies/{policy_id}", response_model=PolicyDto)
async def update_policy(
    policy_id: str,
    payload: PolicyPatchRequest,
    request: Request,
) -> PolicyDto:
    store: Store = request.app.state.store
    hub: AgentHub = request.app.state.hub
    now = utc_now()
    fields = payload.model_fields_set
    agents_to_notify: list[str] = []

    async with store.write() as session:
        policy = await session.get(CertificatePolicy, policy_id)
        if policy is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="policy not found")
        issuance_changed = False
        updated_fields: list[str] = []

        if "identifiers" in fields and payload.identifiers is not None and policy.identifiers != payload.identifiers:
            policy.identifiers = payload.identifiers
            issuance_changed = True
            updated_fields.append("identifiers")
        if "ca_environment" in fields and payload.ca_environment is not None and policy.ca_environment != payload.ca_environment:
            policy.ca_environment = payload.ca_environment
            issuance_changed = True
            updated_fields.append("ca_environment")
        if "delegated_cname_target" in fields and payload.delegated_cname_target is not None and policy.delegated_cname_target != payload.delegated_cname_target:
            policy.delegated_cname_target = payload.delegated_cname_target
            updated_fields.append("delegated_cname_target")
        if "key_algorithm" in fields and payload.key_algorithm is not None and policy.key_algorithm != payload.key_algorithm:
            policy.key_algorithm = payload.key_algorithm
            issuance_changed = True
            updated_fields.append("key_algorithm")
        if "rekey" in fields and payload.rekey is not None and policy.rekey != payload.rekey:
            policy.rekey = payload.rekey
            issuance_changed = True
            updated_fields.append("rekey")
        if "caa_check_enabled" in fields and payload.caa_check_enabled is not None and policy.caa_check_enabled != payload.caa_check_enabled:
            policy.caa_check_enabled = payload.caa_check_enabled
            updated_fields.append("caa_check_enabled")

        if issuance_changed:
            bound = list(
                (
                    await session.execute(
                        select(ServerCertificateInstance).where(
                            ServerCertificateInstance.policy_id == policy_id
                        )
                    )
                )
                .scalars()
                .all()
            )
            for inst in bound:
                inst.desired_generation += 1
                agents_to_notify.append(inst.agent_id)
        if updated_fields:
            policy.updated_at = now
            session.add(
                AuditLog(
                    id=uuid4().hex,
                    actor=_OPERATOR_ACTOR,
                    entity_type="certificate_policy",
                    entity_id=policy_id,
                    event_type="policy_updated",
                    detail_json={
                        "updated_fields": updated_fields,
                        "generation_bumped": issuance_changed,
                    },
                    created_at=now,
                )
            )
        result = _policy_dto(policy)

    for agent_id in dict.fromkeys(agents_to_notify):
        await hub.notify_agent(agent_id)
    return result


@router.post(
    "/certificates",
    response_model=CertificateDetailDto,
    status_code=status.HTTP_201_CREATED,
)
async def create_certificate_instance(
    payload: InstanceCreateRequest,
    request: Request,
) -> CertificateDetailDto:
    store: Store = request.app.state.store
    hub: AgentHub = request.app.state.hub
    now = utc_now()
    instance_id = uuid4().hex

    try:
        async with store.write() as session:
            policy = await session.get(CertificatePolicy, payload.policy_id)
            if policy is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="certificate policy not found",
                )
            agent = await session.get(Agent, payload.agent_id)
            if agent is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="agent not found",
                )
            if agent.revoked_at is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="agent has been revoked",
                )
            if payload.adapter not in agent.supported_adapters:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"adapter {payload.adapter!r} is not supported by agent {agent.id}",
                )
            session.add(
                ServerCertificateInstance(
                    id=instance_id,
                    policy_id=payload.policy_id,
                    agent_id=payload.agent_id,
                    listen_address=payload.listen_address,
                    listen_port=payload.listen_port,
                    sni_hostname=payload.sni_hostname,
                    adapter=payload.adapter,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                AuditLog(
                    id=uuid4().hex,
                    actor=_OPERATOR_ACTOR,
                    entity_type="server_certificate_instance",
                    entity_id=instance_id,
                    event_type="instance_created",
                    detail_json={
                        "policy_id": payload.policy_id,
                        "agent_id": payload.agent_id,
                        "adapter": payload.adapter,
                        "listen_address": payload.listen_address,
                        "listen_port": payload.listen_port,
                        "sni_hostname": payload.sni_hostname,
                    },
                    created_at=now,
                )
            )
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="certificate instance binding already exists",
        ) from exc

    await hub.notify_agent(payload.agent_id)
    async with store.read() as session:
        return await _load_certificate_detail(session, hub, instance_id, now)


@router.post(
    "/certificates/with-policy",
    response_model=CertificateDetailDto,
    status_code=status.HTTP_201_CREATED,
)
async def create_certificate_with_policy(
    payload: CertificateWithPolicyCreateRequest,
    request: Request,
) -> CertificateDetailDto:
    store: Store = request.app.state.store
    hub: AgentHub = request.app.state.hub
    now = utc_now()
    policy_id = uuid4().hex
    instance_id = uuid4().hex

    try:
        async with store.write() as session:
            agent = await session.get(Agent, payload.agent_id)
            if agent is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="agent not found",
                )
            if agent.revoked_at is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="agent has been revoked",
                )
            if payload.adapter not in agent.supported_adapters:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"adapter {payload.adapter!r} is not supported by agent {agent.id}",
                )
            cname_target, caa_enabled = await _resolve_policy_defaults(
                session, payload.policy
            )
            session.add(
                CertificatePolicy(
                    id=policy_id,
                    identifiers=payload.policy.identifiers,
                    ca_environment=payload.policy.ca_environment,
                    challenge_method="dns-01",
                    delegated_cname_target=cname_target,
                    key_algorithm=payload.policy.key_algorithm,
                    rekey=payload.policy.rekey,
                    caa_check_enabled=caa_enabled,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                AuditLog(
                    id=uuid4().hex,
                    actor=_OPERATOR_ACTOR,
                    entity_type="certificate_policy",
                    entity_id=policy_id,
                    event_type="policy_created",
                    detail_json={
                        "identifiers": payload.policy.identifiers,
                        "ca_environment": payload.policy.ca_environment,
                        "delegated_cname_target": cname_target,
                        "key_algorithm": payload.policy.key_algorithm,
                        "rekey": payload.policy.rekey,
                    },
                    created_at=now,
                )
            )
            await session.flush()
            session.add(
                ServerCertificateInstance(
                    id=instance_id,
                    policy_id=policy_id,
                    agent_id=payload.agent_id,
                    listen_address=payload.listen_address,
                    listen_port=payload.listen_port,
                    sni_hostname=payload.sni_hostname,
                    adapter=payload.adapter,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                AuditLog(
                    id=uuid4().hex,
                    actor=_OPERATOR_ACTOR,
                    entity_type="server_certificate_instance",
                    entity_id=instance_id,
                    event_type="instance_created",
                    detail_json={
                        "policy_id": policy_id,
                        "agent_id": payload.agent_id,
                        "adapter": payload.adapter,
                        "listen_address": payload.listen_address,
                        "listen_port": payload.listen_port,
                        "sni_hostname": payload.sni_hostname,
                    },
                    created_at=now,
                )
            )
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="certificate instance binding already exists",
        ) from exc

    await hub.notify_agent(payload.agent_id)
    async with store.read() as session:
        return await _load_certificate_detail(session, hub, instance_id, now)


@router.post("/certificates/{instance_id}/retry-deploy", response_model=RetryDeployResponse)
async def retry_deploy(instance_id: str, request: Request) -> RetryDeployResponse:
    store: Store = request.app.state.store
    hub: AgentHub = request.app.state.hub
    now = utc_now()

    async with store.write() as session:
        inst = await session.get(ServerCertificateInstance, instance_id)
        if inst is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="certificate instance not found",
            )
        has_cert = (
            await session.execute(
                select(IssuedCert.id).where(IssuedCert.instance_id == inst.id).limit(1)
            )
        ).scalar_one_or_none()
        if has_cert is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="cannot retry deploy before an IssuedCert exists",
            )
        inst.deployment_epoch += 1
        new_epoch = inst.deployment_epoch
        agent_id = inst.agent_id
        session.add(
            AuditLog(
                id=uuid4().hex,
                actor=_OPERATOR_ACTOR,
                entity_type="server_certificate_instance",
                entity_id=inst.id,
                event_type="deploy_retried",
                detail_json={"deployment_epoch": new_epoch, "order_created": False},
                created_at=now,
            )
        )

    notified = await hub.notify_agent(agent_id)
    return RetryDeployResponse(
        instance_id=instance_id,
        deployment_epoch=new_epoch,
        notified=notified,
    )


@router.put(
    "/certificates/{instance_id}/rate-limit-override",
    response_model=RateLimitStatusDto,
)
async def set_rate_limit_override(
    instance_id: str,
    payload: RateLimitOverrideRequest,
    request: Request,
) -> RateLimitStatusDto:
    store: Store = request.app.state.store
    issuance_loop: IssuanceLoop | None = request.app.state.issuance_loop
    now = utc_now()

    async with store.write() as session:
        inst = await session.get(ServerCertificateInstance, instance_id)
        if inst is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="certificate instance not found",
            )
        policy = await session.get(CertificatePolicy, inst.policy_id)
        if policy is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="policy not found")
        latest_req = (
            await session.execute(
                select(CertificateRequest)
                .where(
                    CertificateRequest.instance_id == inst.id,
                    CertificateRequest.generation == inst.desired_generation,
                )
                .order_by(CertificateRequest.created_at.desc(), CertificateRequest.id.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if latest_req is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="no CertificateRequest exists for desired_generation",
            )
        existing_order = (
            await session.execute(
                select(Order.id).where(Order.request_id == latest_req.id).limit(1)
            )
        ).scalar_one_or_none()
        if existing_order is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="cannot modify override after an ACME order exists",
            )
        if payload.enabled:
            latest_req.rate_limit_override_granted_at = now
            latest_req.rate_limit_override_actor = _OPERATOR_ACTOR
            event_type = "rate_limit_override_enabled"
        else:
            latest_req.rate_limit_override_granted_at = None
            latest_req.rate_limit_override_actor = None
            event_type = "rate_limit_override_revoked"
        session.add(
            AuditLog(
                id=uuid4().hex,
                actor=_OPERATOR_ACTOR,
                entity_type="rate_limit_bucket",
                entity_id=compute_identifiers_hash(policy.identifiers)[:16],
                event_type=event_type,
                detail_json={
                    "instance_id": inst.id,
                    "request_id": latest_req.id,
                    "operator_override": payload.enabled,
                },
                created_at=now,
            )
        )
        ident_hash = compute_identifiers_hash(policy.identifiers)
        buckets = list(
            (
                await session.execute(
                    select(RateLimitBucket)
                    .where(
                        RateLimitBucket.identifiers_hash == ident_hash,
                        RateLimitBucket.ca_environment == policy.ca_environment,
                        RateLimitBucket.issued_at > now - DEFAULT_WINDOW,
                    )
                    .order_by(RateLimitBucket.issued_at.asc())
                )
            )
            .scalars()
            .all()
        )
        dto = _rate_limit_dto(policy, buckets, latest_req, now)

    if payload.enabled and issuance_loop is not None:
        issuance_loop.clear_order_backoff(latest_req.id)
        issuance_loop.wake()
    return dto


@router.get("/agents", response_model=AgentListResponse)
async def list_agents(request: Request) -> AgentListResponse:
    store: Store = request.app.state.store
    hub: AgentHub = request.app.state.hub
    now = utc_now()
    connected_ids = hub.connected_agent_ids()

    async with store.read() as session:
        agents = list(
            (await session.execute(select(Agent).order_by(Agent.hostname.asc()))).scalars().all()
        )
        count_rows = (
            await session.execute(
                select(ServerCertificateInstance.agent_id, func.count(ServerCertificateInstance.id))
                .group_by(ServerCertificateInstance.agent_id)
            )
        ).all()
        counts_by_agent = {str(aid): int(cnt) for aid, cnt in count_rows}
        pending_tokens = list(
            (
                await session.execute(
                    select(AgentJoinToken)
                    .where(
                        AgentJoinToken.consumed_at.is_(None),
                        AgentJoinToken.expires_at > now,
                    )
                    .order_by(AgentJoinToken.created_at.desc())
                )
            )
            .scalars()
            .all()
        )

    return AgentListResponse(
        server_time=now,
        agents=_agent_dtos(agents, counts_by_agent, connected_ids),
        pending_tokens=[
            JoinTokenSummaryDto(
                id=t.id,
                expires_at=t.expires_at,
                consumed_at=t.consumed_at,
                bound_agent_id=t.bound_agent_id,
                created_at=t.created_at,
            )
            for t in pending_tokens
        ],
    )


@router.post(
    "/agents/join-tokens",
    response_model=JoinTokenCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_agent_join_token(
    request: Request,
    payload: JoinTokenCreateRequest | None = None,
) -> JoinTokenCreatedResponse:
    store: Store = request.app.state.store
    config: ControllerConfig = request.app.state.config
    now = utc_now()
    ttl = (
        payload.ttl_seconds
        if payload is not None and payload.ttl_seconds is not None
        else config.join_token_ttl_seconds
    )
    if config.public_url is not None:
        controller_url = config.public_url
    else:
        raw_host = request.headers.get("host") or f"127.0.0.1:{config.port}"
        controller_url = f"https://{_validate_host_header(raw_host)}"
    token_id, raw_token = await create_join_token(
        store,
        ttl_seconds=ttl,
        actor=_OPERATOR_ACTOR,
        now=now,
    )
    spki_pin = _compute_controller_spki_pin(config)
    parts = [
        "certguard",
        "agent",
        "enroll",
        "--controller-url",
        controller_url,
    ]
    if spki_pin is not None:
        parts.extend(["--pin-spki-sha256", spki_pin])
    parts.extend(["--hostname", "$(hostname -f)", "--token-stdin"])
    install_command = " ".join(
        "$(hostname -f)" if part == "$(hostname -f)" else shlex.quote(part)
        for part in parts
    )
    return JoinTokenCreatedResponse(
        token_id=token_id,
        join_token=raw_token,
        expires_at=now + timedelta(seconds=ttl),
        controller_url=controller_url,
        spki_pin_sha256=spki_pin,
        install_command=install_command,
    )


@router.get("/agents/join-tokens/{token_id}", response_model=JoinTokenStatusDto)
async def get_join_token_status(token_id: str, request: Request) -> JoinTokenStatusDto:
    store: Store = request.app.state.store
    hub: AgentHub = request.app.state.hub
    async with store.read() as session:
        token_row = await session.get(AgentJoinToken, token_id)
    if token_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="join token not found")
    connected = (
        token_row.bound_agent_id is not None
        and token_row.bound_agent_id in hub.connected_agent_ids()
    )
    return JoinTokenStatusDto(
        token_id=token_row.id,
        expires_at=token_row.expires_at,
        consumed_at=token_row.consumed_at,
        bound_agent_id=token_row.bound_agent_id,
        agent_connected=connected,
    )


@router.post("/agents/{agent_id}/revoke", response_model=AgentDto)
async def revoke_agent_endpoint(agent_id: str, request: Request) -> AgentDto:
    store: Store = request.app.state.store
    hub: AgentHub = request.app.state.hub
    found = await revoke_agent(store, hub, agent_id, actor=_OPERATOR_ACTOR)
    if not found:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="agent not found")
    async with store.read() as session:
        agent = await session.get(Agent, agent_id)
        if agent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="agent not found")
        count = int(
            (
                await session.execute(
                    select(func.count(ServerCertificateInstance.id)).where(
                        ServerCertificateInstance.agent_id == agent_id
                    )
                )
            ).scalar_one()
        )
    return _agent_dtos([agent], {agent_id: count}, hub.connected_agent_ids())[0]


_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_HOST_PORT_RE = re.compile(r"[0-9]{1,5}")


def _validate_host_header(raw_host: str) -> str:
    def _reject() -> HTTPException:
        return HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="invalid Host header; configure CERTGUARD_PUBLIC_URL",
        )

    cleaned = raw_host.strip()
    if (
        not cleaned
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
    ):
        raise _reject()

    port_str: str | None = None
    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket <= 1:
            raise _reject()
        host_part = cleaned[1:end_bracket]
        remainder = cleaned[end_bracket + 1 :]
        if remainder:
            if not remainder.startswith(":"):
                raise _reject()
            port_str = remainder[1:]
        if "%" in host_part:
            raise _reject()
        try:
            ipaddress.IPv6Address(host_part)
        except ValueError as exc:
            raise _reject() from exc
    else:
        if ":" in cleaned:
            host_part, sep, port_str = cleaned.partition(":")
            if not sep or ":" in port_str:
                raise _reject()
        else:
            host_part = cleaned
        if not host_part or len(host_part) > 253 or host_part.endswith("."):
            raise _reject()
        labels = host_part.split(".")
        if any(not _HOST_LABEL_RE.fullmatch(label) for label in labels):
            raise _reject()
        if all(label.isascii() and label.isdigit() for label in labels):
            try:
                ipaddress.IPv4Address(host_part)
            except ValueError as exc:
                raise _reject() from exc

    if port_str is not None:
        if not _HOST_PORT_RE.fullmatch(port_str):
            raise _reject()
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            raise _reject()
    return cleaned


def _events_for_category(category: str) -> tuple[str, ...] | None:
    if category == "all":
        return None
    if category == "exceptions":
        return tuple(
            ev for ev, meta in AUDIT_EVENT_CLASSIFICATIONS.items() if meta.is_exception
        )
    return tuple(
        ev for ev, meta in AUDIT_EVENT_CLASSIFICATIONS.items() if meta.category == category
    )


def _events_for_outcome(outcome: str) -> tuple[str, ...]:
    return tuple(
        ev
        for ev, meta in AUDIT_EVENT_CLASSIFICATIONS.items()
        if meta.deployment_outcome == outcome
    )


async def _matching_audit_ids_for_query(
    session: AsyncSession,
    needle: str,
) -> tuple[set[str], set[str], set[str]]:
    inst_rows = (
        await session.execute(
            select(
                ServerCertificateInstance.id,
                ServerCertificateInstance.sni_hostname,
                CertificatePolicy.identifiers,
            ).join(CertificatePolicy, ServerCertificateInstance.policy_id == CertificatePolicy.id)
        )
    ).all()
    matched_inst_ids = {
        iid
        for iid, sni, idents in inst_rows
        if needle in sni.lower()
        or needle in iid.lower()
        or (isinstance(idents, list) and any(needle in str(d).lower() for d in idents))
    }
    matched_order_ids: set[str] = set()
    if matched_inst_ids:
        matched_order_ids = set(
            (
                await session.execute(
                    select(Order.id)
                    .join(CertificateRequest, Order.request_id == CertificateRequest.id)
                    .where(CertificateRequest.instance_id.in_(matched_inst_ids))
                )
            )
            .scalars()
            .all()
        )
    ag_rows = (await session.execute(select(Agent.id, Agent.hostname))).all()
    matched_agent_ids = {aid for aid, host in ag_rows if needle in host.lower()}
    return matched_inst_ids, matched_order_ids, matched_agent_ids


def _normalize_query_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _escape_like_pattern(needle: str) -> str:
    escaped = needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _build_audit_where_clauses(
    *,
    category: str,
    outcome: DeploymentOutcome | None,
    instance_id: str | None,
    entity_type: str | None,
    entity_id: str | None,
    since: datetime | None,
    until: datetime | None,
    query_text: str,
    matched_inst_ids: set[str],
    matched_order_ids: set[str],
    matched_agent_ids: set[str],
    scoped_order_ids: set[str],
) -> list[Any]:
    clauses: list[Any] = []
    cat_events = _events_for_category(category)
    if cat_events is not None:
        if category == "config":
            clauses.append(
                or_(
                    AuditLog.event_type.in_(cat_events),
                    AuditLog.event_type.notin_(tuple(AUDIT_EVENT_CLASSIFICATIONS)),
                )
            )
        else:
            clauses.append(AuditLog.event_type.in_(cat_events))
    if outcome is not None:
        clauses.append(AuditLog.event_type.in_(_events_for_outcome(outcome)))
    if entity_type is not None:
        clauses.append(AuditLog.entity_type == entity_type)
    if entity_id is not None:
        clauses.append(AuditLog.entity_id == entity_id)
    if instance_id is not None:
        inst_clauses = [
            and_(
                AuditLog.entity_type == "server_certificate_instance",
                AuditLog.entity_id == instance_id,
            ),
            AuditLog.detail_json["instance_id"].as_string() == instance_id,
        ]
        if scoped_order_ids:
            inst_clauses.append(
                and_(AuditLog.entity_type == "order", AuditLog.entity_id.in_(scoped_order_ids))
            )
        clauses.append(or_(*inst_clauses))
    if since is not None:
        clauses.append(AuditLog.created_at >= _normalize_query_utc(since))
    if until is not None:
        clauses.append(AuditLog.created_at <= _normalize_query_utc(until))
    if query_text:
        pattern = _escape_like_pattern(query_text)
        q_clauses: list[Any] = [
            AuditLog.event_type.ilike(pattern, escape="\\"),
            AuditLog.actor.ilike(pattern, escape="\\"),
            AuditLog.entity_id.ilike(pattern, escape="\\"),
        ]
        if matched_inst_ids:
            q_clauses.append(
                and_(
                    AuditLog.entity_type == "server_certificate_instance",
                    AuditLog.entity_id.in_(matched_inst_ids),
                )
            )
            q_clauses.append(
                AuditLog.detail_json["instance_id"].as_string().in_(matched_inst_ids)
            )
        if matched_order_ids:
            q_clauses.append(
                and_(AuditLog.entity_type == "order", AuditLog.entity_id.in_(matched_order_ids))
            )
        if matched_agent_ids:
            q_clauses.append(
                and_(AuditLog.entity_type == "agent", AuditLog.entity_id.in_(matched_agent_ids))
            )
        clauses.append(or_(*q_clauses))
    return clauses


async def _query_audit_rows(
    session: AsyncSession,
    *,
    q: str,
    category: str,
    outcome: DeploymentOutcome | None,
    instance_id: str | None,
    entity_type: str | None,
    entity_id: str | None,
    since: datetime | None,
    until: datetime | None,
    cursor: str | None,
    limit: int,
) -> tuple[list[AuditLogDto], str | None]:
    needle = q.strip().lower()
    matched_inst_ids: set[str] = set()
    matched_order_ids: set[str] = set()
    matched_agent_ids: set[str] = set()
    if needle:
        matched_inst_ids, matched_order_ids, matched_agent_ids = (
            await _matching_audit_ids_for_query(session, needle)
        )
    scoped_order_ids: set[str] = set()
    if instance_id is not None:
        scoped_order_ids = set(
            (
                await session.execute(
                    select(Order.id)
                    .join(CertificateRequest, Order.request_id == CertificateRequest.id)
                    .where(CertificateRequest.instance_id == instance_id)
                )
            )
            .scalars()
            .all()
        )
    clauses = _build_audit_where_clauses(
        category=category,
        outcome=outcome,
        instance_id=instance_id,
        entity_type=entity_type,
        entity_id=entity_id,
        since=since,
        until=until,
        query_text=needle,
        matched_inst_ids=matched_inst_ids,
        matched_order_ids=matched_order_ids,
        matched_agent_ids=matched_agent_ids,
        scoped_order_ids=scoped_order_ids,
    )
    if cursor is not None:
        cursor_ts, cursor_id = _decode_cursor(cursor)
        clauses.append(
            or_(
                AuditLog.created_at < cursor_ts,
                and_(AuditLog.created_at == cursor_ts, AuditLog.id < cursor_id),
            )
        )
    stmt = select(AuditLog)
    if clauses:
        stmt = stmt.where(*clauses)
    stmt = stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(limit + 1)
    rows = list((await session.execute(stmt)).scalars().all())
    next_cursor: str | None = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = _encode_cursor(rows[-1].created_at, rows[-1].id)
    dtos = await _resolve_audit_dtos(session, rows)
    return dtos, next_cursor


@router.get("/audit-logs", response_model=AuditLogPageDto)
async def list_audit_logs(
    request: Request,
    q: str = "",
    category: Literal[
        "all", "exceptions", "acme", "deployment", "fencing", "override", "agent", "config"
    ] = "all",
    outcome: DeploymentOutcome | None = None,
    instance_id: str | None = None,
    entity_type: str | None = None,
    entity_id: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    cursor: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
) -> AuditLogPageDto:
    store: Store = request.app.state.store
    async with store.read() as session:
        count_rows = (
            await session.execute(
                select(AuditLog.event_type, func.count(AuditLog.id)).group_by(AuditLog.event_type)
            )
        ).all()
        items, next_cursor = await _query_audit_rows(
            session,
            q=q,
            category=category,
            outcome=outcome,
            instance_id=instance_id,
            entity_type=entity_type,
            entity_id=entity_id,
            since=since,
            until=until,
            cursor=cursor,
            limit=limit,
        )

    counts = {
        "all": 0,
        "exceptions": 0,
        "fencing": 0,
        "override": 0,
        "acme": 0,
        "deployment": 0,
        "agent": 0,
        "config": 0,
    }
    for event_type, cnt in count_rows:
        n = int(cnt)
        cls = classify_audit_event(str(event_type))
        counts["all"] += n
        counts[cls.category] += n
        if cls.is_exception:
            counts["exceptions"] += n

    return AuditLogPageDto(
        items=items,
        next_cursor=next_cursor,
        counts=AuditCountsDto(**counts),
    )


@router.get("/audit-logs/export")
async def export_audit_logs(
    request: Request,
    q: str = "",
    category: Literal[
        "all", "exceptions", "acme", "deployment", "fencing", "override", "agent", "config"
    ] = "all",
    outcome: DeploymentOutcome | None = None,
    instance_id: str | None = None,
    entity_type: str | None = None,
    entity_id: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    max_rows: int = Query(default=5000, ge=1, le=10000),
) -> StreamingResponse:
    store: Store = request.app.state.store
    async with store.read() as session:
        items, next_cursor = await _query_audit_rows(
            session,
            q=q,
            category=category,
            outcome=outcome,
            instance_id=instance_id,
            entity_type=entity_type,
            entity_id=entity_id,
            since=since,
            until=until,
            cursor=None,
            limit=max_rows,
        )
    truncated = next_cursor is not None

    async def _stream() -> AsyncIterator[bytes]:
        yield b"["
        for idx, item in enumerate(items):
            if idx > 0:
                yield b","
            yield item.model_dump_json().encode("utf-8")
        yield b"]"

    return StreamingResponse(
        _stream(),
        media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="certguard-audit.json"',
            "X-Certguard-Truncated": "true" if truncated else "false",
        },
    )
