from __future__ import annotations

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path

from certguard.controller.projections import (
    AUDIT_EVENT_CLASSIFICATIONS,
    AuditEventLike,
    RateLimitEntryLike,
    classify_audit_event,
    derive_delegated_cname_target,
    derive_deployment_outcome,
    derive_issuance_status,
    derive_lifecycle_steps,
    mask_webhook_url,
    summarize_audit_event,
    summarize_rate_limit_bucket,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _emitted_event_types_in_src() -> set[str]:
    found: set[str] = set()
    audit_call_names = {"AuditLog", "_make_audit_log", "_audit", "_persist_order_status"}
    for path in (REPO_ROOT / "src" / "certguard" / "controller").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func_name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else node.func.attr
                if isinstance(node.func, ast.Attribute)
                else None
            )
            if func_name not in audit_call_names:
                continue
            for kw in node.keywords:
                if (
                    kw.arg in {"event_type", "audit_event"}
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                ):
                    found.add(kw.value.value)
    return found


def test_audit_event_table_covers_every_literal_emitted_event() -> None:
    emitted = _emitted_event_types_in_src()
    assert emitted
    missing = emitted - set(AUDIT_EVENT_CLASSIFICATIONS)
    assert missing == set(), f"Unclassified event_types: {sorted(missing)}"
    for outcome in ("verified", "rolled_back", "rejected_validation", "skipped_stale"):
        assert f"deployment_{outcome}" in AUDIT_EVENT_CLASSIFICATIONS


def test_classify_audit_event_fallback_for_unknown_event() -> None:
    cls = classify_audit_event("future_custom_event")
    assert cls.category == "config"
    assert cls.is_exception is False
    assert cls.tone == "neutral"
    assert cls.outcome_label == "future_custom_event"


def test_derive_issuance_status_precedence() -> None:
    assert (
        derive_issuance_status(
            has_issued_for_request=True,
            has_any_issued_cert=True,
            order_status="invalid",
            challenge_statuses=("invalid",),
            latest_request_event_type="rate_limit_blocked",
        )
        == "issued"
    )
    assert (
        derive_issuance_status(
            has_issued_for_request=False,
            has_any_issued_cert=True,
            order_status="invalid",
            challenge_statuses=(),
            latest_request_event_type=None,
        )
        == "failed"
    )
    assert (
        derive_issuance_status(
            has_issued_for_request=False,
            has_any_issued_cert=True,
            order_status=None,
            challenge_statuses=(),
            latest_request_event_type="rate_limit_blocked",
        )
        == "rate_limited"
    )
    assert (
        derive_issuance_status(
            has_issued_for_request=False,
            has_any_issued_cert=False,
            order_status="pending",
            challenge_statuses=("pending",),
            latest_request_event_type=None,
        )
        == "pending_dns"
    )
    assert (
        derive_issuance_status(
            has_issued_for_request=False,
            has_any_issued_cert=True,
            order_status=None,
            challenge_statuses=(),
            latest_request_event_type="csr_accepted",
        )
        == "renewing"
    )
    assert (
        derive_issuance_status(
            has_issued_for_request=False,
            has_any_issued_cert=False,
            order_status=None,
            challenge_statuses=(),
            latest_request_event_type=None,
        )
        == "awaiting_csr"
    )


def test_derive_deployment_outcome_separates_skipped_stale() -> None:
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    proj = derive_deployment_outcome(
        [
            AuditEventLike(
                event_type="deployment_skipped_stale",
                created_at=t0 + timedelta(minutes=5),
                detail_json={"deployment_epoch": 2},
            ),
            AuditEventLike(
                event_type="deployment_verified",
                created_at=t0,
                detail_json={
                    "generation": 2,
                    "deployment_epoch": 2,
                    "observed_revision": "gen-2-abc",
                    "logs": "probe ok",
                },
            ),
        ]
    )
    assert proj.outcome == "verified"
    assert proj.last_skipped_stale_at == t0 + timedelta(minutes=5)
    assert proj.last_deployment_logs == "probe ok"
    assert proj.last_applied_generation == 2


def test_derive_lifecycle_steps_rolled_back_and_rejected() -> None:
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    rolled = derive_lifecycle_steps(
        desired_generation=2,
        csr_created_at=t0,
        order_status="valid",
        challenge_statuses=("valid",),
        issued_at=t0 + timedelta(seconds=20),
        issuance_status="issued",
        deployment=derive_deployment_outcome(
            [
                AuditEventLike(
                    event_type="deployment_rolled_back",
                    created_at=t0 + timedelta(seconds=35),
                    detail_json={"generation": 2, "logs": "tls probe timeout"},
                )
            ]
        ),
        last_error="tls probe timeout",
    )
    assert [step.id for step in rolled] == [
        "csr_generated",
        "dns_01_verified",
        "certificate_issued",
        "config_check_passed",
        "reloaded",
        "tls_verified",
    ]
    assert [step.state for step in rolled] == [
        "done",
        "done",
        "done",
        "done",
        "skipped",
        "failed",
    ]

    rejected = derive_lifecycle_steps(
        desired_generation=2,
        csr_created_at=t0,
        order_status="valid",
        challenge_statuses=("valid",),
        issued_at=t0 + timedelta(seconds=20),
        issuance_status="issued",
        deployment=derive_deployment_outcome(
            [
                AuditEventLike(
                    event_type="deployment_rejected_validation",
                    created_at=t0 + timedelta(seconds=30),
                    detail_json={"generation": 2, "logs": "nginx -t failed"},
                )
            ]
        ),
        last_error="nginx -t failed",
    )
    assert [step.state for step in rejected] == [
        "done",
        "done",
        "done",
        "failed",
        "pending",
        "pending",
    ]

    retried = derive_lifecycle_steps(
        desired_generation=2,
        csr_created_at=t0,
        order_status="valid",
        challenge_statuses=("valid",),
        issued_at=t0 + timedelta(seconds=20),
        issuance_status="issued",
        deployment=derive_deployment_outcome(
            [
                AuditEventLike(
                    event_type="deployment_rolled_back",
                    created_at=t0 + timedelta(seconds=35),
                    detail_json={"generation": 2, "logs": "tls probe timeout"},
                )
            ]
        ),
        last_error="tls probe timeout",
        deployment_epoch=2,
        last_attempted_epoch=1,
    )
    assert [step.state for step in retried] == [
        "done",
        "done",
        "done",
        "active",
        "pending",
        "pending",
    ]


def test_summarize_rate_limit_bucket_excludes_ari_exempt() -> None:
    now = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
    entries = [
        RateLimitEntryLike(
            id=f"b{i}",
            issued_at=now - timedelta(days=6 - i),
            order_id=f"o{i}",
            ari_exempt=False,
            operator_override=False,
        )
        for i in range(5)
    ]
    entries.append(
        RateLimitEntryLike(
            id="ari",
            issued_at=now - timedelta(hours=2),
            order_id="o-ari",
            ari_exempt=True,
            operator_override=False,
        )
    )
    entries.append(
        RateLimitEntryLike(
            id="old",
            issued_at=now - timedelta(days=9),
            order_id="o-old",
            ari_exempt=False,
            operator_override=False,
        )
    )
    summary = summarize_rate_limit_bucket(
        identifiers_hash="a" * 64,
        ca_environment="letsencrypt-prod",
        buckets=entries,
        latest_request_override_at=now - timedelta(minutes=5),
        latest_request_override_actor="operator:ui",
        now=now,
    )
    assert summary.used_count == 5
    assert summary.blocked is True
    assert summary.override_enabled is True
    assert summary.override_by == "operator:ui"
    assert summary.retry_after_at == (now - timedelta(days=6)) + timedelta(days=7)
    assert len(summary.entries) == 6


def test_mask_webhook_url_and_summary() -> None:
    masked = mask_webhook_url("https://user:pass@hooks.example.com:8443/alerts/team?token=secret#frag")
    assert masked == "https://hooks.example.com:8443/..."
    assert "secret" not in masked
    assert "pass" not in masked
    assert "alerts" not in masked
    assert mask_webhook_url("https://ntfy.sh/my-secret-topic-987654") == "https://ntfy.sh/..."
    assert (
        mask_webhook_url("https://webhook.site/7f2d0f21-secret-uuid")
        == "https://webhook.site/..."
    )
    assert mask_webhook_url("https://hooks.example.com/") == "https://hooks.example.com"
    assert "deployment_epoch to 4" in summarize_audit_event("deploy_retried", {"deployment_epoch": 4})


def test_round4_projections_reconciliation_failed_tiebreak_legacy_gen_and_long_cname() -> None:
    t0 = datetime(2026, 12, 25, 10, 0, tzinfo=UTC)

    assert (
        derive_issuance_status(
            has_issued_for_request=False,
            has_any_issued_cert=False,
            order_status="pending",
            challenge_statuses=("pending",),
            latest_request_event_type="reconciliation_failed",
        )
        == "failed"
    )
    failed_dns_steps = derive_lifecycle_steps(
        desired_generation=1,
        csr_created_at=t0,
        order_status="pending",
        challenge_statuses=("pending",),
        issued_at=None,
        issuance_status="failed",
        deployment=derive_deployment_outcome([]),
        last_error="403 Invalid token",
    )
    assert failed_dns_steps[1].state == "failed"

    same_ts_outcome = derive_deployment_outcome(
        [
            AuditEventLike(
                event_type="deployment_rolled_back",
                created_at=t0,
                detail_json={"deployment_epoch": 1, "generation": 1},
            ),
            AuditEventLike(
                event_type="deployment_verified",
                created_at=t0,
                detail_json={"deployment_epoch": 2, "generation": 1},
            ),
        ]
    )
    assert same_ts_outcome.outcome == "verified"

    legacy_steps = derive_lifecycle_steps(
        desired_generation=2,
        csr_created_at=None,
        order_status=None,
        challenge_statuses=(),
        issued_at=None,
        issuance_status="awaiting_csr",
        deployment=derive_deployment_outcome(
            [
                AuditEventLike(
                    event_type="deployment_verified",
                    created_at=t0,
                    detail_json={"deployment_epoch": 1},
                )
            ]
        ),
        last_error=None,
    )
    assert [step.state for step in legacy_steps[3:]] == ["pending", "pending", "pending"]

    long_domain = "payments-gateway-staging.us-east-1.internal-services.example.com"
    derived = derive_delegated_cname_target(
        long_domain,
        [{"source_suffix": "example.com", "target_zone": "acme-verify.net"}],
    )
    assert derived == f"{long_domain}.acme-verify.net"
    assert all(len(label) <= 63 for label in derived.split("."))
