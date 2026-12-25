from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final, Literal
from urllib.parse import urlsplit

from certguard.controller.acme.ratelimit import DEFAULT_MAX_CERTIFICATES, DEFAULT_WINDOW

IssuanceStatus = Literal[
    "awaiting_csr",
    "pending_dns",
    "renewing",
    "rate_limited",
    "issued",
    "failed",
]
AppliedDeploymentOutcome = Literal["verified", "rolled_back", "rejected_validation"]
DeploymentOutcome = Literal[
    "verified",
    "rolled_back",
    "rejected_validation",
    "skipped_stale",
]
LifecycleStepId = Literal[
    "csr_generated",
    "dns_01_verified",
    "certificate_issued",
    "config_check_passed",
    "reloaded",
    "tls_verified",
]
LifecycleStepState = Literal["done", "active", "failed", "skipped", "pending"]
AuditCategory = Literal["acme", "deployment", "fencing", "override", "agent", "config"]
AuditTone = Literal["ok", "info", "warn", "error", "stale", "neutral"]

_FAILURE_REQUEST_EVENTS: Final[frozenset[str]] = frozenset(
    {
        "caa_preflight_blocked",
        "caa_preflight_failed",
        "order_create_failed",
        "reconciliation_failed",
    }
)
_APPLIED_DEPLOYMENT_EVENTS: Final[dict[str, AppliedDeploymentOutcome]] = {
    "deployment_verified": "verified",
    "deployment_rolled_back": "rolled_back",
    "deployment_rejected_validation": "rejected_validation",
}
_STALE_DEPLOYMENT_EVENTS: Final[frozenset[str]] = frozenset(
    {"deployment_skipped_stale", "deployment_report_stale_ignored"}
)


@dataclass(frozen=True, slots=True)
class AuditEventClassification:
    category: AuditCategory
    outcome_label: str
    deployment_outcome: DeploymentOutcome | None
    is_exception: bool
    tone: AuditTone


@dataclass(frozen=True, slots=True)
class AuditEventLike:
    event_type: str
    created_at: datetime
    detail_json: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class DeploymentProjection:
    outcome: AppliedDeploymentOutcome | None
    last_skipped_stale_at: datetime | None
    last_deployment_logs: str | None
    last_applied_at: datetime | None
    last_applied_generation: int | None


@dataclass(frozen=True, slots=True)
class LifecycleStepProjection:
    id: LifecycleStepId
    label: str
    short_label: str
    state: LifecycleStepState
    timestamp: datetime | None
    detail: str


@dataclass(frozen=True, slots=True)
class RateLimitEntryLike:
    id: str
    issued_at: datetime
    order_id: str | None
    ari_exempt: bool
    operator_override: bool


@dataclass(frozen=True, slots=True)
class RateLimitEntryProjection:
    id: str
    issued_at: datetime
    order_id: str | None
    ari_exempt: bool
    operator_override: bool


@dataclass(frozen=True, slots=True)
class RateLimitSummaryProjection:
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
    entries: tuple[RateLimitEntryProjection, ...]


AUDIT_EVENT_CLASSIFICATIONS: Final[dict[str, AuditEventClassification]] = {
    "csr_accepted": AuditEventClassification("agent", "accepted", None, False, "info"),
    "csr_ignored_stale_generation": AuditEventClassification(
        "fencing", "stale_csr", None, False, "stale"
    ),
    "csr_rejected_unauthorized": AuditEventClassification(
        "agent", "unauthorized", None, True, "error"
    ),
    "csr_rejected_conflict": AuditEventClassification(
        "agent", "conflict", None, True, "error"
    ),
    "csr_rejected_invalid": AuditEventClassification(
        "agent", "invalid_csr", None, True, "error"
    ),
    "deployment_verified": AuditEventClassification(
        "deployment", "verified", "verified", False, "ok"
    ),
    "deployment_rolled_back": AuditEventClassification(
        "deployment", "rolled_back", "rolled_back", True, "warn"
    ),
    "deployment_rejected_validation": AuditEventClassification(
        "deployment", "rejected_validation", "rejected_validation", True, "error"
    ),
    "deployment_skipped_stale": AuditEventClassification(
        "fencing", "skipped_stale", "skipped_stale", False, "stale"
    ),
    "deployment_report_stale_ignored": AuditEventClassification(
        "fencing", "stale_ignored", "skipped_stale", False, "stale"
    ),
    "deployment_report_rejected_unauthorized": AuditEventClassification(
        "deployment", "unauthorized", None, True, "error"
    ),
    "deployment_report_rejected_future_epoch": AuditEventClassification(
        "fencing", "future_epoch", None, True, "error"
    ),
    "deployment_report_rejected_invalid": AuditEventClassification(
        "deployment", "invalid_report", None, True, "error"
    ),
    "join_token_created": AuditEventClassification(
        "agent", "token_created", None, False, "info"
    ),
    "agent_revoked": AuditEventClassification("agent", "revoked", None, True, "warn"),
    "agent_enrolled": AuditEventClassification("agent", "enrolled", None, False, "ok"),
    "agent_reenrolled": AuditEventClassification("agent", "reenrolled", None, False, "info"),
    "caa_preflight_checked": AuditEventClassification(
        "acme", "caa_checked", None, False, "neutral"
    ),
    "caa_preflight_failed": AuditEventClassification(
        "acme", "caa_failed", None, True, "error"
    ),
    "caa_preflight_blocked": AuditEventClassification(
        "acme", "caa_blocked", None, True, "error"
    ),
    "rate_limit_blocked": AuditEventClassification(
        "override", "rate_limited", None, True, "warn"
    ),
    "order_created": AuditEventClassification("acme", "order_created", None, False, "info"),
    "order_create_failed": AuditEventClassification(
        "acme", "order_failed", None, True, "error"
    ),
    "order_finalized": AuditEventClassification("acme", "finalized", None, False, "info"),
    "order_invalid": AuditEventClassification("acme", "order_invalid", None, True, "error"),
    "certificate_issued": AuditEventClassification("acme", "issued", None, False, "ok"),
    "dns_cleanup_failed": AuditEventClassification(
        "acme", "cleanup_failed", None, True, "warn"
    ),
    "reconciliation_failed": AuditEventClassification(
        "acme", "reconcile_failed", None, True, "error"
    ),
    "ari_poll_succeeded": AuditEventClassification("acme", "ari_polled", None, False, "neutral"),
    "ari_poll_failed": AuditEventClassification("acme", "ari_failed", None, True, "warn"),
    "ari_renewal_triggered": AuditEventClassification(
        "acme", "renewal_triggered", None, False, "info"
    ),
    "policy_created": AuditEventClassification("config", "policy_created", None, False, "info"),
    "policy_updated": AuditEventClassification("config", "policy_updated", None, False, "info"),
    "instance_created": AuditEventClassification(
        "config", "instance_created", None, False, "info"
    ),
    "deploy_retried": AuditEventClassification("deployment", "retry_queued", None, True, "info"),
    "rate_limit_override_enabled": AuditEventClassification(
        "override", "override_enabled", None, True, "warn"
    ),
    "rate_limit_override_revoked": AuditEventClassification(
        "override", "override_revoked", None, True, "neutral"
    ),
    "provider_settings_updated": AuditEventClassification(
        "config", "settings_updated", None, False, "info"
    ),
    "webhook_test_sent": AuditEventClassification("config", "webhook_test", None, False, "info"),
}


def classify_audit_event(event_type: str) -> AuditEventClassification:
    """Return display category, outcome label, exception flag, and tone for an AuditLog event."""
    found = AUDIT_EVENT_CLASSIFICATIONS.get(event_type)
    if found is not None:
        return found
    return AuditEventClassification(
        category="config",
        outcome_label=event_type,
        deployment_outcome=None,
        is_exception=False,
        tone="neutral",
    )


def summarize_audit_event(event_type: str, detail_json: Mapping[str, Any]) -> str:
    """Build a compact single-line operator summary from an AuditLog payload."""
    if event_type == "deployment_verified":
        rev = detail_json.get("observed_revision") or "unknown"
        epoch = detail_json.get("deployment_epoch")
        return f"Verified {rev} at epoch {epoch} via live TLS probe"
    if event_type == "deployment_rolled_back":
        epoch = detail_json.get("deployment_epoch")
        return f"Rolled back epoch {epoch} after reload or TLS probe failure"
    if event_type == "deployment_rejected_validation":
        epoch = detail_json.get("deployment_epoch")
        return f"Adapter validation rejected epoch {epoch} before symlink swap"
    if event_type in _STALE_DEPLOYMENT_EVENTS:
        epoch = detail_json.get("deployment_epoch")
        return f"Skipped stale deployment snapshot for epoch {epoch}"
    if event_type == "rate_limit_blocked":
        used = detail_json.get("used_count")
        limit = detail_json.get("limit")
        return f"Local RateLimitBucket blocked order ({used}/{limit} in 7d)"
    if event_type == "rate_limit_override_enabled":
        return "Operator enabled explicit RateLimitBucket override for next order"
    if event_type == "rate_limit_override_revoked":
        return "Operator revoked RateLimitBucket override"
    if event_type == "deploy_retried":
        epoch = detail_json.get("deployment_epoch")
        return f"Incremented deployment_epoch to {epoch} without creating an ACME order"
    if event_type == "certificate_issued":
        epoch = detail_json.get("deployment_epoch")
        return f"Certificate issued and queued at epoch {epoch}"
    if event_type == "order_created":
        status = detail_json.get("status")
        replaces = detail_json.get("replaces_cert_id")
        suffix = " (ARI replace)" if replaces else ""
        return f"Created ACME order ({status}){suffix}"
    if event_type == "ari_renewal_triggered":
        prev_gen = detail_json.get("previous_generation")
        new_gen = detail_json.get("new_generation")
        return f"ARI window triggered renewal gen-{prev_gen} to gen-{new_gen}"
    if event_type == "agent_enrolled":
        return f"Enrolled agent {detail_json.get('hostname', '')}".strip()
    if event_type == "agent_revoked":
        return "Agent certificate revoked and active session disconnected"
    if event_type == "join_token_created":
        return "Created single-use AgentJoinToken"
    if event_type == "caa_preflight_blocked":
        return "CAA preflight blocked order creation"
    if event_type == "provider_settings_updated":
        fields = detail_json.get("updated_fields")
        if isinstance(fields, list) and fields:
            return f"Updated provider settings: {', '.join(str(f) for f in fields)}"
        return "Updated provider settings"
    if event_type == "webhook_test_sent":
        code = detail_json.get("status_code")
        ok = detail_json.get("ok")
        return f"Webhook test {'succeeded' if ok else 'failed'} (HTTP {code})"
    err = detail_json.get("error") or detail_json.get("reason")
    if isinstance(err, str) and err:
        return err[:200]
    return event_type.replace("_", " ")


def derive_issuance_status(
    *,
    has_issued_for_request: bool,
    has_any_issued_cert: bool,
    order_status: str | None,
    challenge_statuses: Sequence[str],
    latest_request_event_type: str | None,
) -> IssuanceStatus:
    """Derive instance issuance status from durable request, order, challenge, and audit state."""
    if has_issued_for_request:
        return "issued"
    if order_status == "invalid" or any(st == "invalid" for st in challenge_statuses):
        return "failed"
    if latest_request_event_type == "reconciliation_failed":
        return "failed"
    if order_status is None and latest_request_event_type in _FAILURE_REQUEST_EVENTS:
        return "failed"
    if order_status is None and latest_request_event_type == "rate_limit_blocked":
        return "rate_limited"
    if order_status == "pending":
        return "pending_dns"
    if order_status in {"ready", "processing", "valid"} or has_any_issued_cert:
        return "renewing"
    return "awaiting_csr"


def derive_deployment_outcome(
    events: Sequence[AuditEventLike],
) -> DeploymentProjection:
    """Extract latest applied deployment outcome separately from stale-skip audit events."""
    def _sort_key(event: AuditEventLike) -> tuple[datetime, int]:
        raw_epoch = event.detail_json.get("deployment_epoch")
        epoch = (
            raw_epoch
            if isinstance(raw_epoch, int) and not isinstance(raw_epoch, bool)
            else -1
        )
        return (event.created_at, epoch)

    ordered = sorted(events, key=_sort_key, reverse=True)
    applied: AppliedDeploymentOutcome | None = None
    last_logs: str | None = None
    last_applied_at: datetime | None = None
    last_applied_generation: int | None = None
    last_skipped_stale_at: datetime | None = None

    for event in ordered:
        if last_skipped_stale_at is None and event.event_type in _STALE_DEPLOYMENT_EVENTS:
            last_skipped_stale_at = event.created_at
        if applied is None and event.event_type in _APPLIED_DEPLOYMENT_EVENTS:
            applied = _APPLIED_DEPLOYMENT_EVENTS[event.event_type]
            raw_logs = event.detail_json.get("logs")
            last_logs = raw_logs if isinstance(raw_logs, str) and raw_logs else None
            last_applied_at = event.created_at
            raw_gen = event.detail_json.get("generation")
            last_applied_generation = raw_gen if isinstance(raw_gen, int) else None
        if applied is not None and last_skipped_stale_at is not None:
            break

    return DeploymentProjection(
        outcome=applied,
        last_skipped_stale_at=last_skipped_stale_at,
        last_deployment_logs=last_logs,
        last_applied_at=last_applied_at,
        last_applied_generation=last_applied_generation,
    )


def derive_lifecycle_steps(
    *,
    desired_generation: int,
    csr_created_at: datetime | None,
    order_status: str | None,
    challenge_statuses: Sequence[str],
    issued_at: datetime | None,
    issuance_status: IssuanceStatus,
    deployment: DeploymentProjection,
    last_error: str | None,
    deployment_epoch: int | None = None,
    last_attempted_epoch: int | None = None,
) -> tuple[LifecycleStepProjection, ...]:
    """Compute the six ordered lifecycle steps for one certificate instance."""
    if csr_created_at is not None:
        csr_step = LifecycleStepProjection(
            id="csr_generated",
            label="CSR generated",
            short_label="CSR",
            state="done",
            timestamp=csr_created_at,
            detail=f"Submitted for gen-{desired_generation}",
        )
    else:
        csr_step = LifecycleStepProjection(
            id="csr_generated",
            label="CSR generated",
            short_label="CSR",
            state="active",
            timestamp=None,
            detail=f"Awaiting CSR for gen-{desired_generation}",
        )

    if issued_at is not None or order_status in {"ready", "processing", "valid"} or (
        challenge_statuses and all(st == "valid" for st in challenge_statuses)
    ):
        dns_state: LifecycleStepState = "done"
        dns_detail = "Delegated DNS-01 TXT validated"
    elif any(st == "invalid" for st in challenge_statuses) or (
        issuance_status == "failed" and order_status == "pending"
    ):
        dns_state = "failed"
        dns_detail = last_error or "DNS-01 challenge failed"
    elif order_status == "pending":
        dns_state = "active"
        dns_detail = "Waiting for TXT propagation"
    elif issuance_status in {"failed", "rate_limited"} and order_status is None:
        dns_state = "skipped"
        dns_detail = last_error or "Order creation blocked before DNS-01"
    else:
        dns_state = "pending"
        dns_detail = "Pending ACME order"

    dns_step = LifecycleStepProjection(
        id="dns_01_verified",
        label="DNS-01 verified",
        short_label="DNS-01",
        state=dns_state,
        timestamp=issued_at if dns_state == "done" else None,
        detail=dns_detail,
    )

    if issued_at is not None:
        issued_step = LifecycleStepProjection(
            id="certificate_issued",
            label="Certificate issued",
            short_label="Issued",
            state="done",
            timestamp=issued_at,
            detail="Leaf and chain persisted",
        )
    elif order_status in {"ready", "processing"}:
        issued_step = LifecycleStepProjection(
            id="certificate_issued",
            label="Certificate issued",
            short_label="Issued",
            state="active",
            timestamp=None,
            detail=f"Order {order_status}",
        )
    elif issuance_status == "rate_limited":
        issued_step = LifecycleStepProjection(
            id="certificate_issued",
            label="Certificate issued",
            short_label="Issued",
            state="skipped",
            timestamp=None,
            detail="Blocked by local RateLimitBucket",
        )
    elif issuance_status == "failed":
        issued_step = LifecycleStepProjection(
            id="certificate_issued",
            label="Certificate issued",
            short_label="Issued",
            state="failed",
            timestamp=None,
            detail=last_error or "Issuance failed",
        )
    else:
        issued_step = LifecycleStepProjection(
            id="certificate_issued",
            label="Certificate issued",
            short_label="Issued",
            state="pending",
            timestamp=None,
            detail="Awaiting certificate issuance",
        )

    retry_pending = (
        deployment_epoch is not None
        and last_attempted_epoch is not None
        and deployment_epoch > last_attempted_epoch
    )
    outcome_for_current = (
        None
        if retry_pending
        else (
            deployment.outcome
            if deployment.last_applied_generation == desired_generation
            or (
                deployment.last_applied_generation is None
                and desired_generation == 1
                and issued_at is not None
            )
            else None
        )
    )

    if outcome_for_current == "verified":
        cfg_step = LifecycleStepProjection(
            id="config_check_passed",
            label="Configuration check passed",
            short_label="Validate",
            state="done",
            timestamp=deployment.last_applied_at,
            detail="Adapter validate exited 0",
        )
        reload_step = LifecycleStepProjection(
            id="reloaded",
            label="Reloaded",
            short_label="Reload",
            state="done",
            timestamp=deployment.last_applied_at,
            detail="Symlink swapped and adapter reloaded",
        )
        tls_step = LifecycleStepProjection(
            id="tls_verified",
            label="TLS verified",
            short_label="TLS probe",
            state="done",
            timestamp=deployment.last_applied_at,
            detail="Live TLS probe matched leaf fingerprint",
        )
    elif outcome_for_current == "rejected_validation":
        cfg_step = LifecycleStepProjection(
            id="config_check_passed",
            label="Configuration check passed",
            short_label="Validate",
            state="failed",
            timestamp=deployment.last_applied_at,
            detail=deployment.last_deployment_logs or "Adapter validate failed before swap",
        )
        reload_step = LifecycleStepProjection(
            id="reloaded",
            label="Reloaded",
            short_label="Reload",
            state="pending",
            timestamp=None,
            detail="Not attempted after validation failure",
        )
        tls_step = LifecycleStepProjection(
            id="tls_verified",
            label="TLS verified",
            short_label="TLS probe",
            state="pending",
            timestamp=None,
            detail="Not attempted after validation failure",
        )
    elif outcome_for_current == "rolled_back":
        cfg_step = LifecycleStepProjection(
            id="config_check_passed",
            label="Configuration check passed",
            short_label="Validate",
            state="done",
            timestamp=deployment.last_applied_at,
            detail="Adapter validate passed before symlink swap",
        )
        reload_step = LifecycleStepProjection(
            id="reloaded",
            label="Reloaded",
            short_label="Reload",
            state="skipped",
            timestamp=deployment.last_applied_at,
            detail="Reverted after reload or TLS probe failure",
        )
        tls_step = LifecycleStepProjection(
            id="tls_verified",
            label="TLS verified",
            short_label="TLS probe",
            state="failed",
            timestamp=deployment.last_applied_at,
            detail=deployment.last_deployment_logs or "Rolled back to previous revision",
        )
    elif issued_at is not None:
        cfg_step = LifecycleStepProjection(
            id="config_check_passed",
            label="Configuration check passed",
            short_label="Validate",
            state="active",
            timestamp=None,
            detail="Awaiting agent deployment report",
        )
        reload_step = LifecycleStepProjection(
            id="reloaded",
            label="Reloaded",
            short_label="Reload",
            state="pending",
            timestamp=None,
            detail="Awaiting validation step",
        )
        tls_step = LifecycleStepProjection(
            id="tls_verified",
            label="TLS verified",
            short_label="TLS probe",
            state="pending",
            timestamp=None,
            detail="Awaiting reload step",
        )
    else:
        cfg_step = LifecycleStepProjection(
            id="config_check_passed",
            label="Configuration check passed",
            short_label="Validate",
            state="pending",
            timestamp=None,
            detail="Awaiting issued certificate",
        )
        reload_step = LifecycleStepProjection(
            id="reloaded",
            label="Reloaded",
            short_label="Reload",
            state="pending",
            timestamp=None,
            detail="Awaiting issued certificate",
        )
        tls_step = LifecycleStepProjection(
            id="tls_verified",
            label="TLS verified",
            short_label="TLS probe",
            state="pending",
            timestamp=None,
            detail="Awaiting issued certificate",
        )

    return (csr_step, dns_step, issued_step, cfg_step, reload_step, tls_step)


def summarize_rate_limit_bucket(
    *,
    identifiers_hash: str,
    ca_environment: str,
    buckets: Sequence[RateLimitEntryLike],
    latest_request_override_at: datetime | None,
    latest_request_override_actor: str | None,
    now: datetime,
    limit: int = DEFAULT_MAX_CERTIFICATES,
) -> RateLimitSummaryProjection:
    """Summarize active 7-day non-ARI issuance reservations mirroring RateLimitGate."""
    cutoff = now - DEFAULT_WINDOW
    in_window = sorted(
        (b for b in buckets if b.issued_at > cutoff),
        key=lambda b: b.issued_at,
    )
    non_exempt = [b for b in in_window if not b.ari_exempt]
    used_count = len(non_exempt)
    blocked = used_count >= limit
    retry_after_at = (
        non_exempt[used_count - limit].issued_at + DEFAULT_WINDOW if blocked else None
    )
    return RateLimitSummaryProjection(
        identifiers_hash=identifiers_hash,
        ca_environment=ca_environment,
        used_count=used_count,
        limit=limit,
        window_days=DEFAULT_WINDOW.days,
        retry_after_at=retry_after_at,
        blocked=blocked,
        override_enabled=latest_request_override_at is not None,
        override_by=latest_request_override_actor,
        override_granted_at=latest_request_override_at,
        entries=tuple(
            RateLimitEntryProjection(
                id=b.id,
                issued_at=b.issued_at,
                order_id=b.order_id,
                ari_exempt=b.ari_exempt,
                operator_override=b.operator_override,
            )
            for b in in_window
        ),
    )


def mask_webhook_url(raw_url: str) -> str:
    """Return scheme and host without credentials, path segments, query, or fragment."""
    parts = urlsplit(raw_url.strip())
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port is not None else host
    has_hidden_suffix = (
        any(seg for seg in parts.path.split("/"))
        or bool(parts.query)
        or bool(parts.fragment)
    )
    if not has_hidden_suffix:
        return f"{parts.scheme}://{netloc}"
    return f"{parts.scheme}://{netloc}/..."


def derive_delegated_cname_target(
    identifier: str,
    rules: Sequence[Mapping[str, str]],
) -> str | None:
    """Resolve a delegated CNAME target using the longest matching source_suffix rule."""
    host = identifier.strip().rstrip(".").lower().removeprefix("*.")
    if not host:
        return None
    best_suffix = ""
    best_zone = ""
    for rule in rules:
        suffix = rule.get("source_suffix", "").strip().rstrip(".").lower()
        target_zone = rule.get("target_zone", "").strip().rstrip(".").lower()
        if not suffix or not target_zone:
            continue
        if (host == suffix or host.endswith(f".{suffix}")) and len(suffix) > len(best_suffix):
            best_suffix = suffix
            best_zone = target_zone
    if not best_zone:
        return None
    label = host.replace(".", "-")
    if len(label) <= 63:
        return f"{label}.{best_zone}"
    return f"{host}.{best_zone}"
