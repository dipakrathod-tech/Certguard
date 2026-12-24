"""Initial Certguard Phase 1 schema.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-24 00:00:00.000000
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "certificate_policies",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("identifiers", sa.JSON(), nullable=False),
        sa.Column("ca_environment", sa.String(length=64), nullable=False),
        sa.Column("challenge_method", sa.String(length=32), nullable=False),
        sa.Column("delegated_cname_target", sa.String(length=255), nullable=False),
        sa.Column("key_algorithm", sa.String(length=32), nullable=False),
        sa.Column("rekey", sa.Boolean(), nullable=False),
        sa.Column("caa_check_enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "challenge_method = 'dns-01'",
            name="ck_certificate_policies_challenge_method_dns_01",
        ),
        sa.CheckConstraint(
            "key_algorithm IN ('ecdsa-p256', 'rsa-2048')",
            name="ck_certificate_policies_key_algorithm",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_certificate_policies"),
    )

    op.create_table(
        "agents",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("mtls_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("cert_not_after", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("supported_adapters", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_agents"),
        sa.UniqueConstraint("mtls_fingerprint", name="uq_agents_mtls_fingerprint"),
    )

    op.create_table(
        "agent_join_tokens",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("bound_agent_id", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "bound_agent_id IS NULL OR consumed_at IS NOT NULL",
            name="ck_agent_join_tokens_bound_requires_consumed",
        ),
        sa.ForeignKeyConstraint(
            ["bound_agent_id"],
            ["agents.id"],
            name="fk_agent_join_tokens_bound_agent_id_agents",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_agent_join_tokens"),
        sa.UniqueConstraint("token_hash", name="uq_agent_join_tokens_token_hash"),
    )

    op.create_table(
        "server_certificate_instances",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("policy_id", sa.String(length=64), nullable=False),
        sa.Column("agent_id", sa.String(length=64), nullable=False),
        sa.Column("desired_generation", sa.Integer(), nullable=False),
        sa.Column("deployment_epoch", sa.Integer(), nullable=False),
        sa.Column("observed_generation", sa.Integer(), nullable=False),
        sa.Column("observed_revision", sa.String(length=255), nullable=True),
        sa.Column("last_attempted_epoch", sa.Integer(), nullable=False),
        sa.Column("observed_fingerprint_sha256", sa.String(length=64), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("listen_address", sa.String(length=255), nullable=False),
        sa.Column("listen_port", sa.Integer(), nullable=False),
        sa.Column("sni_hostname", sa.String(length=255), nullable=False),
        sa.Column("adapter", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "desired_generation >= 1",
            name="ck_server_certificate_instances_desired_gen_ge_1",
        ),
        sa.CheckConstraint(
            "deployment_epoch >= 0",
            name="ck_server_certificate_instances_deploy_epoch_ge_0",
        ),
        sa.CheckConstraint(
            "observed_generation >= 0",
            name="ck_server_certificate_instances_obs_gen_ge_0",
        ),
        sa.CheckConstraint(
            "last_attempted_epoch >= 0",
            name="ck_server_certificate_instances_last_epoch_ge_0",
        ),
        sa.CheckConstraint(
            "listen_port >= 1 AND listen_port <= 65535",
            name="ck_server_certificate_instances_listen_port_range",
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.id"],
            name="fk_server_certificate_instances_agent_id_agents",
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["certificate_policies.id"],
            name="fk_server_certificate_instances_policy_id_certificate_policies",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_server_certificate_instances"),
        sa.UniqueConstraint(
            "policy_id",
            "agent_id",
            "listen_address",
            "listen_port",
            "sni_hostname",
            name="uq_server_cert_instance_binding",
        ),
    )

    op.create_table(
        "certificate_requests",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("instance_id", sa.String(length=64), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("csr_pem", sa.Text(), nullable=False),
        sa.Column("public_key_spki_sha256", sa.String(length=64), nullable=False),
        sa.Column("submitted_by_agent_id", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "generation >= 1",
            name="ck_certificate_requests_generation_ge_1",
        ),
        sa.ForeignKeyConstraint(
            ["instance_id"],
            ["server_certificate_instances.id"],
            name="fk_cert_requests_instance_id",
        ),
        sa.ForeignKeyConstraint(
            ["submitted_by_agent_id"],
            ["agents.id"],
            name="fk_certificate_requests_submitted_by_agent_id_agents",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_certificate_requests"),
    )
    op.create_index(
        "ix_cert_requests_instance_gen",
        "certificate_requests",
        ["instance_id", "generation"],
    )

    op.create_table(
        "orders",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("order_url", sa.String(length=1024), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("replaces_cert_id", sa.String(length=255), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("certificate_chain_pem", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["request_id"],
            ["certificate_requests.id"],
            name="fk_orders_request_id_certificate_requests",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_orders"),
    )

    op.create_table(
        "challenges",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("order_id", sa.String(length=64), nullable=False),
        sa.Column("identifier", sa.String(length=255), nullable=False),
        sa.Column("challenge_type", sa.String(length=32), nullable=False),
        sa.Column("token", sa.String(length=255), nullable=False),
        sa.Column("dns_record_name", sa.String(length=255), nullable=False),
        sa.Column("dns_record_value", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "challenge_type = 'dns-01'",
            name="ck_challenges_challenge_type_dns_01",
        ),
        sa.ForeignKeyConstraint(
            ["order_id"],
            ["orders.id"],
            name="fk_challenges_order_id_orders",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_challenges"),
    )

    op.create_table(
        "issued_certs",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("instance_id", sa.String(length=64), nullable=False),
        sa.Column("order_id", sa.String(length=64), nullable=False),
        sa.Column("cert_id", sa.String(length=255), nullable=False),
        sa.Column("leaf_fingerprint_sha256", sa.String(length=64), nullable=False),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fullchain_pem", sa.Text(), nullable=False),
        sa.Column("ari_next_check_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ari_window_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ari_window_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ari_retry_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ari_explanation_url", sa.String(length=1024), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["instance_id"],
            ["server_certificate_instances.id"],
            name="fk_issued_certs_instance_id_server_certificate_instances",
        ),
        sa.ForeignKeyConstraint(
            ["order_id"],
            ["orders.id"],
            name="fk_issued_certs_order_id_orders",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_issued_certs"),
        sa.UniqueConstraint("cert_id", name="uq_issued_certs_cert_id"),
        sa.UniqueConstraint("order_id", name="uq_issued_certs_order_id"),
    )

    op.create_table(
        "rate_limit_buckets",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("identifiers_hash", sa.String(length=64), nullable=False),
        sa.Column("ca_environment", sa.String(length=64), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("order_id", sa.String(length=64), nullable=True),
        sa.Column("ari_exempt", sa.Boolean(), nullable=False),
        sa.Column("operator_override", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(
            ["order_id"],
            ["orders.id"],
            name="fk_rate_limit_buckets_order_id_orders",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_rate_limit_buckets"),
    )
    op.create_index(
        "ix_rate_limit_buckets_lookup",
        "rate_limit_buckets",
        ["identifiers_hash", "ca_environment", "issued_at"],
    )

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("entity_type", sa.String(length=64), nullable=False),
        sa.Column("entity_id", sa.String(length=64), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("detail_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_audit_logs"),
    )
    op.create_index(
        "ix_audit_logs_entity_created_at",
        "audit_logs",
        ["entity_type", "entity_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_audit_logs_entity_created_at", table_name="audit_logs")
    op.drop_table("audit_logs")

    op.drop_index("ix_rate_limit_buckets_lookup", table_name="rate_limit_buckets")
    op.drop_table("rate_limit_buckets")

    op.drop_table("issued_certs")
    op.drop_table("challenges")
    op.drop_table("orders")

    op.drop_index("ix_cert_requests_instance_gen", table_name="certificate_requests")
    op.drop_table("certificate_requests")

    op.drop_table("server_certificate_instances")
    op.drop_table("agent_join_tokens")
    op.drop_table("agents")
    op.drop_table("certificate_policies")
