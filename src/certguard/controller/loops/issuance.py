from __future__ import annotations

import asyncio
import hashlib
import math
from collections.abc import Awaitable, Callable, Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from certguard.controller.acme.ari import AriCertIdError, compute_cert_id
from certguard.controller.acme.provider import (
    AcmeAlreadyReplacedError,
    AcmeBadNonceError,
    AcmeChallenge,
    AcmeError,
    AcmeOrder,
    AcmeProtocolError,
    ACMEProvider,
    AcmeRateLimitError,
    AcmeSubproblem,
)
from certguard.controller.acme.ratelimit import (
    RateLimitExceededError,
    RateLimitGate,
    normalize_identifiers,
)
from certguard.controller.db.models import (
    AuditLog,
    CertificatePolicy,
    CertificateRequest,
    Challenge,
    IssuedCert,
    Order,
    ServerCertificateInstance,
    utc_now,
)
from certguard.controller.db.store import Store
from certguard.controller.dns.caa import (
    CaaLookupError,
    CaaPreflightResult,
    CaaQueryResponse,
    check_caa_preflight,
)
from certguard.controller.dns.solver import (
    ChallengeSolver,
    DnsRecordRef,
    DnsSolverError,
    normalize_dns_name,
)
from certguard.controller.notify import FailureAlertCallback

_AUDIT_ACTOR = "controller:issuance_loop"
_ERR_ALREADY_REPLACED = "urn:ietf:params:acme:error:alreadyReplaced"
_REPLACES_REJECTION_STATUSES = frozenset({400, 403, 404, 409})
_REPLACES_DETAIL_ERROR_TYPES = frozenset(
    {
        None,
        "urn:ietf:params:acme:error:malformed",
        "urn:ietf:params:acme:error:conflict",
    }
)
_TERMINAL_AUTHZ_STATUSES = frozenset(
    {"valid", "invalid", "deactivated", "expired", "revoked"}
)
_TERMINAL_CHALLENGE_STATUSES = frozenset({"valid", "invalid"})


@dataclass(frozen=True, slots=True)
class IssuanceTickSummary:
    processed_requests: int = 0
    orders_created: int = 0
    certs_issued: int = 0
    waiting_dns: int = 0
    waiting_ca: int = 0
    rate_limited: int = 0
    caa_blocked: int = 0
    failed: int = 0


@dataclass(slots=True)
class _MutableTickCounts:
    processed_requests: int = 0
    orders_created: int = 0
    certs_issued: int = 0
    waiting_dns: int = 0
    waiting_ca: int = 0
    rate_limited: int = 0
    caa_blocked: int = 0
    failed: int = 0

    def freeze(self) -> IssuanceTickSummary:
        return IssuanceTickSummary(
            processed_requests=self.processed_requests,
            orders_created=self.orders_created,
            certs_issued=self.certs_issued,
            waiting_dns=self.waiting_dns,
            waiting_ca=self.waiting_ca,
            rate_limited=self.rate_limited,
            caa_blocked=self.caa_blocked,
            failed=self.failed,
        )


@dataclass(frozen=True, slots=True)
class _ReconcileTarget:
    instance_id: str
    agent_id: str
    identifiers: tuple[str, ...]
    ca_environment: str
    delegated_cname_target: str
    caa_check_enabled: bool
    request_id: str
    csr_pem: str
    rate_limit_override_granted_at: datetime | None = None
    order_id: str | None = None
    order_url: str | None = None
    order_status: str | None = None
    order_certificate_chain_pem: str | None = None


@dataclass(frozen=True, slots=True)
class _OrderReservation:
    action: str
    bucket_id: str | None = None
    replaces_cert_id: str | None = None
    replaced_cert_row_id: str | None = None
    is_ari_replace: bool = False


@dataclass(frozen=True, slots=True)
class _CreateOrderBackoff:
    exp_delay_seconds: float
    next_retry_at: datetime


def _extract_cert_identifiers(fullchain_pem: str) -> frozenset[str]:
    try:
        cert = x509.load_pem_x509_certificate(fullchain_pem.encode("utf-8"))
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        dns_names = san.value.get_values_for_type(x509.DNSName)
    except (TypeError, ValueError, UnsupportedAlgorithm, UnicodeEncodeError, x509.ExtensionNotFound):
        return frozenset()
    normalized = {
        name.strip().rstrip(".").lower()
        for name in dns_names
        if isinstance(name, str) and name.strip().rstrip(".")
    }
    return frozenset(normalized)


def _is_replaces_rejection(exc: AcmeError) -> bool:
    if isinstance(exc, AcmeAlreadyReplacedError):
        return True
    if exc.error_type == _ERR_ALREADY_REPLACED:
        return True
    if exc.status_code not in _REPLACES_REJECTION_STATUSES:
        return False
    if exc.error_type in _REPLACES_DETAIL_ERROR_TYPES:
        detail = (exc.detail or "").lower()
        if "replaces" in detail or "replacement" in detail:
            return True
    for sub in exc.subproblems:
        if sub.error_type == _ERR_ALREADY_REPLACED:
            return True
        if sub.error_type in _REPLACES_DETAIL_ERROR_TYPES:
            sub_detail = (sub.detail or "").lower()
            if "replaces" in sub_detail or "replacement" in sub_detail:
                return True
    return False


def _serialize_subproblems(
    subproblems: tuple[AcmeSubproblem, ...],
) -> list[dict[str, str | None]]:
    return [
        {
            "type": sub.error_type,
            "detail": sub.detail,
            "identifier": sub.identifier,
        }
        for sub in subproblems
    ]


def _ensure_utc(value: datetime, *, label: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{label} must be a timezone-aware datetime")
    return value.astimezone(UTC)


def _validate_interval(value: float, *, label: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError(f"{label} must be a non-negative finite number")
    return float(value)


async def _wait_for_wakeup(
    wake_event: asyncio.Event,
    stop_event: asyncio.Event | None,
    timeout: float,
) -> None:
    waiters: list[asyncio.Task[bool]] = [asyncio.create_task(wake_event.wait())]
    if stop_event is not None:
        waiters.append(asyncio.create_task(stop_event.wait()))
    try:
        await asyncio.wait(
            waiters,
            timeout=timeout,
            return_when=asyncio.FIRST_COMPLETED,
        )
    finally:
        for task in waiters:
            if not task.done():
                task.cancel()
        await asyncio.gather(*waiters, return_exceptions=True)


def _make_audit_log(
    *,
    entity_type: str,
    entity_id: str,
    event_type: str,
    detail: dict[str, object],
    now: datetime,
) -> AuditLog:
    return AuditLog(
        id=uuid4().hex,
        actor=_AUDIT_ACTOR,
        entity_type=entity_type,
        entity_id=entity_id,
        event_type=event_type,
        detail_json=detail,
        created_at=now,
    )


def _caa_checked_log(
    *,
    instance_id: str,
    request_id: str,
    result: CaaPreflightResult,
    now: datetime,
) -> AuditLog:
    return _make_audit_log(
        entity_type="server_certificate_instance",
        entity_id=instance_id,
        event_type="caa_preflight_checked",
        detail={
            "request_id": request_id,
            "identifier": result.identifier,
            "allowed": result.allowed,
            "dnssec_active": result.dnssec_active,
            "matched_domain": result.matched_domain,
            "effective_tag": result.effective_tag,
            "guidance": list(result.guidance),
            "reason": result.reason,
        },
        now=now,
    )


async def _resolve_ari_replacement(
    session: AsyncSession,
    target: _ReconcileTarget,
    *,
    account_url: str | None,
    now: datetime,
) -> tuple[str, str] | None:
    latest_issued = (
        await session.execute(
            select(IssuedCert)
            .join(Order, IssuedCert.order_id == Order.id)
            .join(
                CertificateRequest,
                Order.request_id == CertificateRequest.id,
            )
            .where(IssuedCert.instance_id == target.instance_id)
            .order_by(
                CertificateRequest.generation.desc(),
                IssuedCert.created_at.desc(),
                IssuedCert.id.desc(),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if (
        latest_issued is None
        or latest_issued.ari_window_start is None
        or now < latest_issued.ari_window_start
        or latest_issued.ari_replace_attempted_at is not None
        or latest_issued.ari_replace_rejected_at is not None
    ):
        return None
    if (
        latest_issued.ca_environment is None
        or latest_issued.ca_environment != target.ca_environment
    ):
        return None
    if (
        account_url is None
        or latest_issued.account_url is None
        or latest_issued.account_url != account_url
    ):
        return None
    cert_identifiers = _extract_cert_identifiers(latest_issued.fullchain_pem)
    target_identifiers = set(normalize_identifiers(target.identifiers))
    if not (cert_identifiers & target_identifiers):
        return None
    existing_replacement = (
        await session.execute(
            select(Order.id)
            .where(Order.replaces_cert_id == latest_issued.cert_id)
            .limit(1)
        )
    ).scalar_one_or_none()
    if existing_replacement is not None:
        return None
    return latest_issued.id, latest_issued.cert_id


class IssuanceLoop:
    """Reconciles desired CertificateRequest rows into IssuedCert rows via ACME DNS-01."""

    def __init__(
        self,
        store: Store,
        acme: ACMEProvider,
        solver: ChallengeSolver,
        *,
        rate_limit_gate: RateLimitGate | None = None,
        ca_domain: str = "letsencrypt.org",
        expected_account_uri: str | None = None,
        caa_resolver: Callable[[str], Awaitable[CaaQueryResponse]] | None = None,
        caa_nameservers: Sequence[str] | None = None,
        poll_interval_seconds: float = 5.0,
        create_order_backoff_base_seconds: float = 5.0,
        create_order_backoff_max_seconds: float = 300.0,
        clock: Callable[[], datetime] | None = None,
        on_state_change: Callable[[str], Awaitable[None]] | None = None,
        on_failure: FailureAlertCallback | None = None,
    ) -> None:
        self._store = store
        self._acme = acme
        self._solver: ChallengeSolver | None = solver
        self._rate_limit_gate = (
            rate_limit_gate if rate_limit_gate is not None else RateLimitGate()
        )
        self._ca_domain = ca_domain
        self._expected_account_uri = expected_account_uri
        self._caa_resolver = caa_resolver
        self._caa_nameservers = (
            tuple(caa_nameservers) if caa_nameservers is not None else None
        )
        self._poll_interval_seconds = _validate_interval(
            poll_interval_seconds, label="poll_interval_seconds"
        )
        self._create_order_backoff_base_seconds = _validate_interval(
            create_order_backoff_base_seconds,
            label="create_order_backoff_base_seconds",
        )
        self._create_order_backoff_max_seconds = _validate_interval(
            create_order_backoff_max_seconds,
            label="create_order_backoff_max_seconds",
        )
        if (
            self._create_order_backoff_max_seconds
            < self._create_order_backoff_base_seconds
        ):
            raise ValueError(
                "create_order_backoff_max_seconds must be >= create_order_backoff_base_seconds"
            )
        self._clock: Callable[[], datetime] = clock if clock is not None else utc_now
        self._on_state_change = on_state_change
        self._on_failure = on_failure
        self._wake_event = asyncio.Event()
        self._active_dns_refs: dict[tuple[str, str], DnsRecordRef] = {}
        self._create_order_backoff: dict[str, _CreateOrderBackoff] = {}
        self._alerted_failures: set[tuple[str, str, str]] = set()

    def wake(self) -> None:
        self._wake_event.set()

    def set_solver(self, solver: ChallengeSolver | None) -> None:
        """Replace or clear the active ChallengeSolver for subsequent DNS-01 calls."""
        self._solver = solver

    def clear_order_backoff(self, request_id: str) -> None:
        """Clear in-memory create_order backoff so the next tick retries immediately."""
        self._create_order_backoff.pop(request_id, None)

    def _now(self) -> datetime:
        return _ensure_utc(self._clock(), label="clock()")

    async def run(self, stop_event: asyncio.Event | None = None) -> None:
        while stop_event is None or not stop_event.is_set():
            self._wake_event.clear()
            await self.run_once()
            if stop_event is not None and stop_event.is_set():
                break
            if self._wake_event.is_set():
                continue
            await _wait_for_wakeup(
                self._wake_event,
                stop_event,
                self._poll_interval_seconds,
            )

    async def run_once(
        self,
        *,
        override_request_ids: Collection[str] = (),
    ) -> IssuanceTickSummary:
        if self._solver is None:
            return _MutableTickCounts().freeze()
        now = self._now()
        overrides = frozenset(override_request_ids)
        targets = await self._load_targets()
        active_request_ids = {target.request_id for target in targets}
        self._create_order_backoff = {
            req_id: state
            for req_id, state in self._create_order_backoff.items()
            if req_id in active_request_ids
        }
        self._alerted_failures = {
            entry
            for entry in self._alerted_failures
            if entry[0] == "dns_cleanup_failed" or entry[1] in active_request_ids
        }
        counts = _MutableTickCounts()
        failed_cleanups: set[tuple[str, str]] = set()

        for target in targets:
            counts.processed_requests += 1
            try:
                await self._reconcile_target(
                    target,
                    now=now,
                    operator_override=(
                        target.request_id in overrides
                        or target.rate_limit_override_granted_at is not None
                    ),
                    clear_backoff=target.request_id in overrides,
                    counts=counts,
                    failed_cleanups=failed_cleanups,
                )
            except (AcmeError, DnsSolverError, AriCertIdError) as exc:
                await self._record_instance_error(
                    target.instance_id,
                    event_type="reconciliation_failed",
                    message=str(exc),
                    detail={
                        "request_id": target.request_id,
                        "order_id": target.order_id,
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    },
                    now=now,
                    alert_key=target.request_id,
                    alert_sig=f"{type(exc).__name__}:{exc}",
                )
                counts.failed += 1
            else:
                self._clear_failure_alerts(
                    event_type="reconciliation_failed",
                    key=target.request_id,
                )

        await self._cleanup_terminal_persisted_dns_refs(
            now=now,
            failed_cleanups=failed_cleanups,
        )
        return counts.freeze()

    async def _load_targets(self) -> list[_ReconcileTarget]:
        targets: list[_ReconcileTarget] = []
        async with self._store.read() as session:
            instances = list(
                (
                    await session.execute(
                        select(ServerCertificateInstance).order_by(
                            ServerCertificateInstance.id.asc()
                        )
                    )
                )
                .scalars()
                .all()
            )
            for instance in instances:
                policy = await session.get(CertificatePolicy, instance.policy_id)
                if policy is None:
                    continue
                request = (
                    await session.execute(
                        select(CertificateRequest)
                        .where(
                            CertificateRequest.instance_id == instance.id,
                            CertificateRequest.generation == instance.desired_generation,
                        )
                        .order_by(
                            CertificateRequest.created_at.desc(),
                            CertificateRequest.id.desc(),
                        )
                        .limit(1)
                    )
                ).scalar_one_or_none()
                if request is None:
                    continue

                existing_cert_id = (
                    await session.execute(
                        select(IssuedCert.id)
                        .join(Order, IssuedCert.order_id == Order.id)
                        .where(Order.request_id == request.id)
                        .limit(1)
                    )
                ).scalar_one_or_none()
                if existing_cert_id is not None:
                    continue

                order = (
                    await session.execute(
                        select(Order)
                        .where(Order.request_id == request.id)
                        .order_by(Order.created_at.desc(), Order.id.desc())
                        .limit(1)
                    )
                ).scalar_one_or_none()

                targets.append(
                    _ReconcileTarget(
                        instance_id=instance.id,
                        agent_id=instance.agent_id,
                        identifiers=tuple(policy.identifiers),
                        ca_environment=policy.ca_environment,
                        delegated_cname_target=policy.delegated_cname_target,
                        caa_check_enabled=policy.caa_check_enabled,
                        request_id=request.id,
                        csr_pem=request.csr_pem,
                        rate_limit_override_granted_at=request.rate_limit_override_granted_at,
                        order_id=order.id if order is not None else None,
                        order_url=order.order_url if order is not None else None,
                        order_status=order.status if order is not None else None,
                        order_certificate_chain_pem=(
                            order.certificate_chain_pem if order is not None else None
                        ),
                    )
                )
        return targets

    async def _reconcile_target(
        self,
        target: _ReconcileTarget,
        *,
        now: datetime,
        operator_override: bool,
        clear_backoff: bool = False,
        counts: _MutableTickCounts,
        failed_cleanups: set[tuple[str, str]] | None = None,
    ) -> None:
        order_id = target.order_id
        order_url = target.order_url
        order_status = target.order_status
        cert_chain_pem = target.order_certificate_chain_pem
        acme_order: AcmeOrder | None = None

        if order_id is None:
            created = await self._create_order_for_target(
                target,
                now=now,
                operator_override=operator_override,
                clear_backoff=clear_backoff,
                counts=counts,
            )
            if created is None:
                return
            order_id, acme_order = created
            order_url = acme_order.order_url
            order_status = acme_order.status

        assert order_id is not None and order_url is not None

        if order_status == "pending":
            result = await self._reconcile_pending(
                target,
                order_id=order_id,
                order_url=order_url,
                acme_order=acme_order,
                now=now,
                counts=counts,
                failed_cleanups=failed_cleanups,
            )
            if result is None:
                return
            acme_order = result
            order_status = acme_order.status

        if order_status == "ready":
            if acme_order is None:
                acme_order = await self._acme.poll_order(order_url)
            if acme_order.status == "ready":
                acme_order = await self._acme.finalize_order(acme_order, target.csr_pem)
                await self._persist_order_status(
                    order_id=order_id,
                    status=acme_order.status,
                    expires_at=acme_order.expires_at,
                    audit_event="order_finalized",
                    audit_detail={
                        "instance_id": target.instance_id,
                        "request_id": target.request_id,
                        "order_id": order_id,
                        "order_url": order_url,
                        "status": acme_order.status,
                    },
                    now=now,
                )
            else:
                await self._persist_order_status(
                    order_id=order_id,
                    status=acme_order.status,
                    expires_at=acme_order.expires_at,
                    now=now,
                )
            order_status = acme_order.status

        if order_status == "processing":
            acme_order = await self._acme.poll_order(order_url)
            await self._persist_order_status(
                order_id=order_id,
                status=acme_order.status,
                expires_at=acme_order.expires_at,
                now=now,
            )
            order_status = acme_order.status
            if order_status == "processing":
                counts.waiting_ca += 1
                return

        if order_status == "valid":
            await self._reconcile_valid(
                target,
                order_id=order_id,
                order_url=order_url,
                cert_chain_pem=cert_chain_pem,
                acme_order=acme_order,
                now=now,
                counts=counts,
                failed_cleanups=failed_cleanups,
            )
            return

        if order_status == "invalid":
            await self._reconcile_invalid(
                target,
                order_id=order_id,
                order_url=order_url,
                acme_order=acme_order,
                now=now,
                counts=counts,
                failed_cleanups=failed_cleanups,
            )

    async def _create_order_for_target(
        self,
        target: _ReconcileTarget,
        *,
        now: datetime,
        operator_override: bool,
        clear_backoff: bool = False,
        counts: _MutableTickCounts,
    ) -> tuple[str, AcmeOrder] | None:
        backoff = self._create_order_backoff.get(target.request_id)
        if backoff is not None:
            if clear_backoff:
                self._create_order_backoff.pop(target.request_id, None)
            elif now < backoff.next_retry_at:
                return None

        caa_results: list[CaaPreflightResult] = []
        if target.caa_check_enabled:
            checked = await self._run_caa_checks(target, now=now, counts=counts)
            if checked is None:
                return None
            caa_results = checked

        allow_ari_replace = True
        pending_caa_results: Sequence[CaaPreflightResult] = caa_results
        while True:
            reservation = await self._claim_order_slot(
                target,
                caa_results=pending_caa_results,
                operator_override=operator_override,
                allow_ari_replace=allow_ari_replace,
                now=now,
            )
            pending_caa_results = ()
            if reservation.action == "skip":
                return None
            if reservation.action == "rate_limited":
                await self._emit_failure_once(
                    event_type="rate_limit_blocked",
                    key=target.request_id,
                    sig="",
                    summary=f"Local rate limit blocked issuance for {', '.join(target.identifiers)}",
                    detail={
                        "instance_id": target.instance_id,
                        "request_id": target.request_id,
                    },
                )
                counts.rate_limited += 1
                return None
            self._clear_failure_alerts(
                event_type="rate_limit_blocked",
                key=target.request_id,
            )

            assert reservation.bucket_id is not None
            try:
                acme_order = await self._acme.create_order(
                    target.identifiers,
                    replaces_cert_id=reservation.replaces_cert_id,
                )
                break
            except AcmeError as exc:
                if (
                    allow_ari_replace
                    and reservation.is_ari_replace
                    and _is_replaces_rejection(exc)
                ):
                    async with self._store.write() as session:
                        if reservation.replaced_cert_row_id is not None:
                            replaced_cert = await session.get(
                                IssuedCert, reservation.replaced_cert_row_id
                            )
                            if replaced_cert is not None:
                                replaced_cert.ari_replace_rejected_at = now
                        await self._rate_limit_gate.release_reservation(
                            session, reservation.bucket_id
                        )
                        instance = await session.get(
                            ServerCertificateInstance, target.instance_id
                        )
                        if instance is not None:
                            instance.last_error = str(exc)
                        session.add(
                            _make_audit_log(
                                entity_type="server_certificate_instance",
                                entity_id=target.instance_id,
                                event_type="order_create_failed",
                                detail={
                                    "request_id": target.request_id,
                                    "replaces_cert_id": reservation.replaces_cert_id,
                                    "replaces_rejected": True,
                                    "status_code": exc.status_code,
                                    "error_type": exc.error_type,
                                    "subproblems": _serialize_subproblems(
                                        exc.subproblems
                                    ),
                                    "error": str(exc),
                                },
                                now=now,
                            )
                        )
                    allow_ari_replace = False
                    continue

                await self._handle_create_order_backoff(
                    target,
                    reservation=reservation,
                    exc=exc,
                    now=now,
                )
                counts.failed += 1
                return None

        new_order_id = uuid4().hex
        async with self._store.write() as session:
            order = Order(
                id=new_order_id,
                request_id=target.request_id,
                order_url=acme_order.order_url,
                status=acme_order.status,
                replaces_cert_id=reservation.replaces_cert_id,
                expires_at=acme_order.expires_at,
                certificate_chain_pem=None,
                created_at=now,
            )
            session.add(order)
            await session.flush()
            await self._rate_limit_gate.attach_order(
                session, reservation.bucket_id, new_order_id
            )
            session.add(
                _make_audit_log(
                    entity_type="order",
                    entity_id=new_order_id,
                    event_type="order_created",
                    detail={
                        "instance_id": target.instance_id,
                        "request_id": target.request_id,
                        "order_id": new_order_id,
                        "order_url": acme_order.order_url,
                        "status": acme_order.status,
                        "replaces_cert_id": reservation.replaces_cert_id,
                        "ari_exempt": reservation.is_ari_replace,
                        "operator_override": operator_override,
                    },
                    now=now,
                )
            )
        self._create_order_backoff.pop(target.request_id, None)
        counts.orders_created += 1
        return new_order_id, acme_order

    async def _handle_create_order_backoff(
        self,
        target: _ReconcileTarget,
        *,
        reservation: _OrderReservation,
        exc: AcmeError,
        now: datetime,
    ) -> None:
        assert reservation.bucket_id is not None
        prev = self._create_order_backoff.get(target.request_id)
        exp_delay = (
            self._create_order_backoff_base_seconds
            if prev is None
            else min(
                prev.exp_delay_seconds * 2.0,
                self._create_order_backoff_max_seconds,
            )
        )
        delay = (
            max(exp_delay, exc.retry_after_seconds)
            if exc.retry_after_seconds is not None
            else exp_delay
        )
        try:
            next_retry_at = now + timedelta(seconds=delay)
        except OverflowError:
            delay = self._create_order_backoff_max_seconds
            next_retry_at = now + timedelta(seconds=delay)
        clear_attempted = (
            reservation.is_ari_replace
            and reservation.replaced_cert_row_id is not None
            and isinstance(exc, (AcmeBadNonceError, AcmeRateLimitError))
        )

        async with self._store.write() as session:
            await self._rate_limit_gate.release_reservation(
                session, reservation.bucket_id
            )
            if clear_attempted and reservation.replaced_cert_row_id is not None:
                replaced_cert = await session.get(
                    IssuedCert, reservation.replaced_cert_row_id
                )
                if replaced_cert is not None:
                    replaced_cert.ari_replace_attempted_at = None
            instance = await session.get(ServerCertificateInstance, target.instance_id)
            if instance is not None:
                instance.last_error = str(exc)
            session.add(
                _make_audit_log(
                    entity_type="server_certificate_instance",
                    entity_id=target.instance_id,
                    event_type="order_create_failed",
                    detail={
                        "request_id": target.request_id,
                        "replaces_cert_id": reservation.replaces_cert_id,
                        "replaces_rejected": False,
                        "status_code": exc.status_code,
                        "error_type": exc.error_type,
                        "subproblems": _serialize_subproblems(exc.subproblems),
                        "backoff_seconds": delay,
                        "next_retry_at": next_retry_at.isoformat(),
                        "error": str(exc),
                    },
                    now=now,
                )
            )
        self._create_order_backoff[target.request_id] = _CreateOrderBackoff(
            exp_delay_seconds=exp_delay,
            next_retry_at=next_retry_at,
        )
        if self._on_failure is not None:
            await self._on_failure(
                "order_create_failed",
                f"ACME order creation failed for {', '.join(target.identifiers)}: {exc}",
                {
                    "instance_id": target.instance_id,
                    "request_id": target.request_id,
                    "status_code": exc.status_code,
                    "error_type": exc.error_type,
                    "backoff_seconds": delay,
                    "error": str(exc),
                },
            )

    async def _run_caa_checks(
        self,
        target: _ReconcileTarget,
        *,
        now: datetime,
        counts: _MutableTickCounts,
    ) -> list[CaaPreflightResult] | None:
        results: list[CaaPreflightResult] = []
        for identifier in target.identifiers:
            try:
                res = await check_caa_preflight(
                    identifier,
                    ca_domain=self._ca_domain,
                    challenge_method="dns-01",
                    expected_account_uri=self._expected_account_uri
                    or self._acme.account_url,
                    resolver=self._caa_resolver,
                    nameservers=self._caa_nameservers,
                )
            except CaaLookupError as exc:
                error_msg = f"CAA preflight failed for {identifier}: {exc}"
                async with self._store.write() as session:
                    for prior in results:
                        session.add(
                            _caa_checked_log(
                                instance_id=target.instance_id,
                                request_id=target.request_id,
                                result=prior,
                                now=now,
                            )
                        )
                    instance = await session.get(
                        ServerCertificateInstance, target.instance_id
                    )
                    if instance is not None:
                        instance.last_error = error_msg
                    session.add(
                        _make_audit_log(
                            entity_type="server_certificate_instance",
                            entity_id=target.instance_id,
                            event_type="caa_preflight_failed",
                            detail={
                                "request_id": target.request_id,
                                "identifier": identifier,
                                "error": str(exc),
                            },
                            now=now,
                        )
                    )
                if self._on_failure is not None:
                    await self._on_failure(
                        "caa_preflight_failed",
                        error_msg,
                        {
                            "instance_id": target.instance_id,
                            "request_id": target.request_id,
                            "identifier": identifier,
                            "error": str(exc),
                        },
                    )
                counts.failed += 1
                return None
            results.append(res)

        blocked = [res for res in results if not res.allowed]
        if blocked:
            guidance = [item for res in results for item in res.guidance]
            dnssec_active = any(res.dnssec_active for res in results)
            reasons = "; ".join(
                f"{res.identifier}: {res.reason or 'not authorized'}" for res in blocked
            )
            error_msg = f"CAA preflight blocked issuance: {reasons}"
            if guidance:
                error_msg = f"{error_msg} ({'; '.join(guidance)})"
            async with self._store.write() as session:
                for res in results:
                    session.add(
                        _caa_checked_log(
                            instance_id=target.instance_id,
                            request_id=target.request_id,
                            result=res,
                            now=now,
                        )
                    )
                instance = await session.get(
                    ServerCertificateInstance, target.instance_id
                )
                if instance is not None:
                    instance.last_error = error_msg
                session.add(
                    _make_audit_log(
                        entity_type="server_certificate_instance",
                        entity_id=target.instance_id,
                        event_type="caa_preflight_blocked",
                        detail={
                            "request_id": target.request_id,
                            "dnssec_active": dnssec_active,
                            "guidance": guidance,
                            "blocked": [
                                {
                                    "identifier": res.identifier,
                                    "matched_domain": res.matched_domain,
                                    "effective_tag": res.effective_tag,
                                    "dnssec_active": res.dnssec_active,
                                    "reason": res.reason,
                                }
                                for res in blocked
                            ],
                        },
                        now=now,
                    )
                )
            if self._on_failure is not None:
                await self._on_failure(
                    "caa_preflight_blocked",
                    error_msg,
                    {
                        "instance_id": target.instance_id,
                        "request_id": target.request_id,
                        "dnssec_active": dnssec_active,
                        "guidance": guidance,
                    },
                )
            counts.caa_blocked += 1
            return None

        return results

    async def _claim_order_slot(
        self,
        target: _ReconcileTarget,
        *,
        caa_results: Sequence[CaaPreflightResult],
        operator_override: bool,
        allow_ari_replace: bool,
        now: datetime,
    ) -> _OrderReservation:
        account_url = self._acme.account_url
        async with self._store.write() as session:
            existing_order_id = (
                await session.execute(
                    select(Order.id)
                    .where(Order.request_id == target.request_id)
                    .limit(1)
                )
            ).scalar_one_or_none()
            if existing_order_id is not None:
                return _OrderReservation(action="skip")

            for res in caa_results:
                session.add(
                    _caa_checked_log(
                        instance_id=target.instance_id,
                        request_id=target.request_id,
                        result=res,
                        now=now,
                    )
                )

            cert_row_id: str | None = None
            replaces_cert_id: str | None = None
            if allow_ari_replace:
                resolved = await _resolve_ari_replacement(
                    session, target, account_url=account_url, now=now
                )
                if resolved is not None:
                    cert_row_id, replaces_cert_id = resolved
                    latest_issued = await session.get(IssuedCert, cert_row_id)
                    if latest_issued is not None:
                        latest_issued.ari_replace_attempted_at = now
            is_ari_replace = replaces_cert_id is not None

            try:
                bucket = await self._rate_limit_gate.check_and_reserve(
                    session,
                    target.identifiers,
                    target.ca_environment,
                    is_ari_replace=is_ari_replace,
                    operator_override=operator_override,
                    request_id=target.request_id,
                    replaces_cert_id=replaces_cert_id,
                    now=now,
                )
            except RateLimitExceededError as exc:
                instance = await session.get(
                    ServerCertificateInstance, target.instance_id
                )
                if instance is not None:
                    instance.last_error = str(exc)
                session.add(
                    _make_audit_log(
                        entity_type="server_certificate_instance",
                        entity_id=target.instance_id,
                        event_type="rate_limit_blocked",
                        detail={
                            "request_id": target.request_id,
                            "identifiers_hash": exc.identifiers_hash,
                            "ca_environment": exc.ca_environment,
                            "used_count": exc.used_count,
                            "limit": exc.limit,
                            "retry_after_at": (
                                exc.retry_after_at.isoformat()
                                if exc.retry_after_at is not None
                                else None
                            ),
                        },
                        now=now,
                    )
                )
                return _OrderReservation(action="rate_limited")

            return _OrderReservation(
                action="reserved",
                bucket_id=bucket.id,
                replaces_cert_id=replaces_cert_id,
                replaced_cert_row_id=cert_row_id,
                is_ari_replace=is_ari_replace,
            )

    async def _reconcile_pending(
        self,
        target: _ReconcileTarget,
        *,
        order_id: str,
        order_url: str,
        acme_order: AcmeOrder | None,
        now: datetime,
        counts: _MutableTickCounts,
        failed_cleanups: set[tuple[str, str]] | None = None,
    ) -> AcmeOrder | None:
        if acme_order is None:
            acme_order = await self._acme.poll_order(order_url)
        challenges = await self._acme.get_challenges(acme_order)
        delegated_name = normalize_dns_name(target.delegated_cname_target)

        await self._persist_order_and_challenges(
            order_id=order_id,
            acme_order=acme_order,
            challenges=challenges,
            delegated_name=delegated_name,
            now=now,
        )

        waiting_dns = False
        submitted_any = False
        any_processing = False
        for ch in challenges:
            if ch.status == "processing":
                any_processing = True
            if ch.authorization_status != "pending" or ch.status != "pending":
                continue

            solver = self._solver
            if solver is None:
                return None
            ref = await solver.present(delegated_name, ch.dns_record_value)
            self._active_dns_refs[(order_id, ch.identifier)] = ref
            await self._persist_challenge_dns_ref(
                order_id=order_id,
                identifier=ch.identifier,
                ref=ref,
            )
            propagated = await solver.verify_propagation(
                delegated_name, ch.dns_record_value
            )
            if not propagated:
                waiting_dns = True
                continue

            resp = await self._acme.submit_challenge_ready(ch)
            submitted_any = True
            await self._update_challenge_status(
                order_id=order_id,
                identifier=ch.identifier,
                status=resp.status,
                last_error=resp.error,
            )

        if submitted_any or any_processing:
            acme_order = await self._acme.poll_order(order_url)
            challenges = await self._acme.get_challenges(acme_order)
            await self._persist_order_and_challenges(
                order_id=order_id,
                acme_order=acme_order,
                challenges=challenges,
                delegated_name=delegated_name,
                now=now,
            )

        for ch in challenges:
            if (
                ch.authorization_status in _TERMINAL_AUTHZ_STATUSES
                or ch.status in _TERMINAL_CHALLENGE_STATUSES
            ):
                await self._cleanup_dns_ref(
                    target.instance_id,
                    order_id,
                    ch.identifier,
                    now=now,
                    failed_cleanups=failed_cleanups,
                )

        if acme_order.status == "pending":
            if waiting_dns:
                counts.waiting_dns += 1
            else:
                counts.waiting_ca += 1
            return None

        return acme_order

    async def _reconcile_valid(
        self,
        target: _ReconcileTarget,
        *,
        order_id: str,
        order_url: str,
        cert_chain_pem: str | None,
        acme_order: AcmeOrder | None,
        now: datetime,
        counts: _MutableTickCounts,
        failed_cleanups: set[tuple[str, str]] | None = None,
    ) -> None:
        if cert_chain_pem is None:
            if acme_order is None or acme_order.certificate_url is None:
                acme_order = await self._acme.poll_order(order_url)
            if acme_order.certificate_url is None:
                raise AcmeProtocolError(
                    f"valid ACME order {order_url} is missing certificate_url"
                )
            fullchain_pem = await self._acme.download_certificate(
                acme_order.certificate_url
            )
            async with self._store.write() as session:
                order = await session.get(Order, order_id)
                if order is not None:
                    order.status = "valid"
                    if acme_order.expires_at is not None:
                        order.expires_at = acme_order.expires_at
                    order.certificate_chain_pem = fullchain_pem
            cert_chain_pem = fullchain_pem

        cert_id = compute_cert_id(cert_chain_pem)
        leaf_cert = x509.load_pem_x509_certificate(cert_chain_pem.encode("utf-8"))
        leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)
        leaf_fingerprint_sha256 = hashlib.sha256(leaf_der).hexdigest()
        not_after = leaf_cert.not_valid_after_utc

        created_issued_cert = False
        bumped_epoch = False
        account_url = self._acme.account_url
        async with self._store.write() as session:
            existing_issued = (
                await session.execute(
                    select(IssuedCert.id)
                    .where(IssuedCert.order_id == order_id)
                    .limit(1)
                )
            ).scalar_one_or_none()
            if existing_issued is None:
                prev_max_gen = (
                    await session.execute(
                        select(CertificateRequest.generation)
                        .join(Order, Order.request_id == CertificateRequest.id)
                        .join(IssuedCert, IssuedCert.order_id == Order.id)
                        .where(IssuedCert.instance_id == target.instance_id)
                        .order_by(CertificateRequest.generation.desc())
                        .limit(1)
                    )
                ).scalar_one_or_none()
                req = await session.get(CertificateRequest, target.request_id)
                req_gen = req.generation if req is not None else 0
                session.add(
                    IssuedCert(
                        id=uuid4().hex,
                        instance_id=target.instance_id,
                        order_id=order_id,
                        cert_id=cert_id,
                        leaf_fingerprint_sha256=leaf_fingerprint_sha256,
                        not_after=not_after,
                        fullchain_pem=cert_chain_pem,
                        ca_environment=target.ca_environment,
                        account_url=account_url,
                        created_at=now,
                    )
                )
                instance = await session.get(
                    ServerCertificateInstance, target.instance_id
                )
                deployment_epoch: int | None = None
                is_stale_generation = (
                    (prev_max_gen is not None and req_gen < prev_max_gen)
                    or (instance is not None and req_gen < instance.observed_generation)
                )
                if instance is not None and not is_stale_generation:
                    instance.last_error = None
                    instance.deployment_epoch += 1
                    deployment_epoch = instance.deployment_epoch
                    bumped_epoch = True
                session.add(
                    _make_audit_log(
                        entity_type="server_certificate_instance",
                        entity_id=target.instance_id,
                        event_type="certificate_issued",
                        detail={
                            "request_id": target.request_id,
                            "order_id": order_id,
                            "cert_id": cert_id,
                            "leaf_fingerprint_sha256": leaf_fingerprint_sha256,
                            "not_after": not_after.isoformat(),
                            "deployment_epoch": deployment_epoch,
                        },
                        now=now,
                    )
                )
                created_issued_cert = True

        await self._cleanup_order_dns_refs(
            target.instance_id,
            order_id,
            now=now,
            failed_cleanups=failed_cleanups,
        )

        if created_issued_cert:
            if bumped_epoch and self._on_state_change is not None:
                await self._on_state_change(target.agent_id)
            counts.certs_issued += 1

    async def _reconcile_invalid(
        self,
        target: _ReconcileTarget,
        *,
        order_id: str,
        order_url: str,
        acme_order: AcmeOrder | None,
        now: datetime,
        counts: _MutableTickCounts,
        failed_cleanups: set[tuple[str, str]] | None = None,
    ) -> None:
        await self._cleanup_order_dns_refs(
            target.instance_id,
            order_id,
            now=now,
            failed_cleanups=failed_cleanups,
        )
        error_msg = (
            acme_order.error
            if acme_order is not None and acme_order.error
            else f"ACME order {order_url} is invalid"
        )
        emitted_invalid = False
        async with self._store.write() as session:
            existing_log = (
                await session.execute(
                    select(AuditLog.id)
                    .where(
                        AuditLog.entity_type == "order",
                        AuditLog.entity_id == order_id,
                        AuditLog.event_type == "order_invalid",
                    )
                    .limit(1)
                )
            ).scalar_one_or_none()
            if existing_log is None:
                instance = await session.get(
                    ServerCertificateInstance, target.instance_id
                )
                if instance is not None:
                    instance.last_error = error_msg
                session.add(
                    _make_audit_log(
                        entity_type="order",
                        entity_id=order_id,
                        event_type="order_invalid",
                        detail={
                            "instance_id": target.instance_id,
                            "request_id": target.request_id,
                            "order_id": order_id,
                            "order_url": order_url,
                            "error": error_msg,
                        },
                        now=now,
                    )
                )
                emitted_invalid = True
        if emitted_invalid and self._on_failure is not None:
            await self._on_failure(
                "order_invalid",
                error_msg,
                {
                    "instance_id": target.instance_id,
                    "request_id": target.request_id,
                    "order_id": order_id,
                    "order_url": order_url,
                    "error": error_msg,
                },
            )
        counts.failed += 1

    async def _persist_order_status(
        self,
        *,
        order_id: str,
        status: str,
        expires_at: datetime | None,
        now: datetime,
        audit_event: str | None = None,
        audit_detail: dict[str, object] | None = None,
    ) -> None:
        async with self._store.write() as session:
            order = await session.get(Order, order_id)
            if order is not None:
                order.status = status
                if expires_at is not None:
                    order.expires_at = expires_at
            if audit_event is not None and audit_detail is not None:
                session.add(
                    _make_audit_log(
                        entity_type="order",
                        entity_id=order_id,
                        event_type=audit_event,
                        detail=audit_detail,
                        now=now,
                    )
                )

    async def _persist_order_and_challenges(
        self,
        *,
        order_id: str,
        acme_order: AcmeOrder,
        challenges: Sequence[AcmeChallenge],
        delegated_name: str,
        now: datetime,
    ) -> None:
        async with self._store.write() as session:
            order = await session.get(Order, order_id)
            if order is not None:
                order.status = acme_order.status
                if acme_order.expires_at is not None:
                    order.expires_at = acme_order.expires_at

            existing_rows = list(
                (
                    await session.execute(
                        select(Challenge)
                        .where(Challenge.order_id == order_id)
                        .order_by(Challenge.created_at.asc(), Challenge.id.asc())
                    )
                )
                .scalars()
                .all()
            )
            by_identifier = {row.identifier: row for row in existing_rows}

            for ch in challenges:
                row = by_identifier.get(ch.identifier)
                if row is None:
                    row = Challenge(
                        id=uuid4().hex,
                        order_id=order_id,
                        identifier=ch.identifier,
                        challenge_type="dns-01",
                        token=ch.token,
                        dns_record_name=delegated_name,
                        dns_record_value=ch.dns_record_value,
                        status=ch.status,
                        last_error=ch.error,
                        created_at=now,
                    )
                    session.add(row)
                    by_identifier[ch.identifier] = row
                else:
                    row.challenge_type = "dns-01"
                    row.token = ch.token
                    row.dns_record_name = delegated_name
                    row.dns_record_value = ch.dns_record_value
                    row.status = ch.status
                    row.last_error = ch.error

    async def _update_challenge_status(
        self,
        *,
        order_id: str,
        identifier: str,
        status: str,
        last_error: str | None,
    ) -> None:
        async with self._store.write() as session:
            row = (
                await session.execute(
                    select(Challenge)
                    .where(
                        Challenge.order_id == order_id,
                        Challenge.identifier == identifier,
                    )
                    .order_by(Challenge.created_at.desc(), Challenge.id.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
            if row is not None:
                row.status = status
                row.last_error = last_error

    async def _persist_challenge_dns_ref(
        self,
        *,
        order_id: str,
        identifier: str,
        ref: DnsRecordRef,
    ) -> None:
        async with self._store.write() as session:
            row = (
                await session.execute(
                    select(Challenge)
                    .where(
                        Challenge.order_id == order_id,
                        Challenge.identifier == identifier,
                    )
                    .order_by(Challenge.created_at.desc(), Challenge.id.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
            if row is not None:
                row.dns_zone_id = ref.zone_id
                row.dns_record_id = ref.record_id

    async def _cleanup_order_dns_refs(
        self,
        instance_id: str,
        order_id: str,
        *,
        now: datetime,
        failed_cleanups: set[tuple[str, str]] | None = None,
    ) -> None:
        identifiers = [
            ident for oid, ident in self._active_dns_refs if oid == order_id
        ]
        for ident in identifiers:
            await self._cleanup_dns_ref(
                instance_id,
                order_id,
                ident,
                now=now,
                failed_cleanups=failed_cleanups,
            )

    async def _cleanup_terminal_persisted_dns_refs(
        self,
        *,
        now: datetime,
        failed_cleanups: set[tuple[str, str]] | None = None,
    ) -> None:
        async with self._store.read() as session:
            rows = list(
                (
                    await session.execute(
                        select(
                            CertificateRequest.instance_id,
                            Challenge.order_id,
                            Challenge.identifier,
                        )
                        .join(Order, Challenge.order_id == Order.id)
                        .join(
                            CertificateRequest,
                            Order.request_id == CertificateRequest.id,
                        )
                        .where(
                            Challenge.dns_zone_id.is_not(None),
                            Challenge.dns_record_id.is_not(None),
                            (
                                Challenge.status.in_(_TERMINAL_CHALLENGE_STATUSES)
                                | Order.status.in_(("valid", "invalid"))
                            ),
                        )
                    )
                ).all()
            )
        for instance_id, order_id, identifier in dict.fromkeys(rows):
            await self._cleanup_dns_ref(
                instance_id,
                order_id,
                identifier,
                now=now,
                failed_cleanups=failed_cleanups,
            )

    async def _cleanup_dns_ref(
        self,
        instance_id: str,
        order_id: str,
        identifier: str,
        *,
        now: datetime,
        failed_cleanups: set[tuple[str, str]] | None = None,
    ) -> None:
        key = (order_id, identifier)
        if failed_cleanups is not None and key in failed_cleanups:
            return
        ref = self._active_dns_refs.get(key)
        if ref is None:
            async with self._store.read() as session:
                row = (
                    await session.execute(
                        select(Challenge)
                        .where(
                            Challenge.order_id == order_id,
                            Challenge.identifier == identifier,
                        )
                        .order_by(Challenge.created_at.desc(), Challenge.id.desc())
                        .limit(1)
                    )
                ).scalar_one_or_none()
            if (
                row is not None
                and row.dns_zone_id is not None
                and row.dns_record_id is not None
            ):
                ref = DnsRecordRef(
                    zone_id=row.dns_zone_id,
                    record_id=row.dns_record_id,
                    record_name=row.dns_record_name,
                    record_value=row.dns_record_value,
                )
        solver = self._solver
        if ref is None or solver is None:
            return
        try:
            await solver.cleanup(ref)
        except DnsSolverError as exc:
            if failed_cleanups is not None:
                failed_cleanups.add(key)
            async with self._store.write() as session:
                session.add(
                    _make_audit_log(
                        entity_type="server_certificate_instance",
                        entity_id=instance_id,
                        event_type="dns_cleanup_failed",
                        detail={
                            "order_id": order_id,
                            "identifier": identifier,
                            "record_name": ref.record_name,
                            "error": str(exc),
                        },
                        now=now,
                    )
                )
            await self._emit_failure_once(
                event_type="dns_cleanup_failed",
                key=f"{order_id}:{identifier}",
                sig=str(exc),
                summary=f"DNS cleanup failed for {ref.record_name}: {exc}",
                detail={
                    "instance_id": instance_id,
                    "order_id": order_id,
                    "identifier": identifier,
                    "record_name": ref.record_name,
                    "error": str(exc),
                },
            )
            return

        self._active_dns_refs.pop(key, None)
        self._clear_failure_alerts(
            event_type="dns_cleanup_failed",
            key=f"{order_id}:{identifier}",
        )
        async with self._store.write() as session:
            rows = list(
                (
                    await session.execute(
                        select(Challenge).where(
                            Challenge.order_id == order_id,
                            Challenge.identifier == identifier,
                        )
                    )
                )
                .scalars()
                .all()
            )
            for row in rows:
                row.dns_zone_id = None
                row.dns_record_id = None

    async def _emit_failure_once(
        self,
        *,
        event_type: str,
        key: str,
        sig: str,
        summary: str,
        detail: dict[str, object],
    ) -> None:
        alert_key = (event_type, key, sig)
        if self._on_failure is None or alert_key in self._alerted_failures:
            return
        self._alerted_failures.add(alert_key)
        await self._on_failure(event_type, summary, detail)

    def _clear_failure_alerts(self, *, event_type: str, key: str) -> None:
        self._alerted_failures = {
            entry
            for entry in self._alerted_failures
            if not (entry[0] == event_type and entry[1] == key)
        }

    async def _record_instance_error(
        self,
        instance_id: str,
        *,
        event_type: str,
        message: str,
        detail: dict[str, object],
        now: datetime,
        alert_key: str | None = None,
        alert_sig: str | None = None,
    ) -> None:
        async with self._store.write() as session:
            instance = await session.get(ServerCertificateInstance, instance_id)
            if instance is not None:
                instance.last_error = message
            session.add(
                _make_audit_log(
                    entity_type="server_certificate_instance",
                    entity_id=instance_id,
                    event_type=event_type,
                    detail=detail,
                    now=now,
                )
            )
        if alert_key is not None:
            await self._emit_failure_once(
                event_type=event_type,
                key=alert_key,
                sig=alert_sig if alert_sig is not None else message,
                summary=message,
                detail={"instance_id": instance_id, **detail},
            )
        elif self._on_failure is not None:
            await self._on_failure(
                event_type,
                message,
                {"instance_id": instance_id, **detail},
            )
