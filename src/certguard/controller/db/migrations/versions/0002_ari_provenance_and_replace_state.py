"""Add ARI provenance, replacement state, and rate-limit reservation tracking.

Revision ID: 0002_ari_provenance_and_replace_state
Revises: 0001_initial_schema
Create Date: 2026-12-24 20:25:00.000000
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_ari_provenance_and_replace_state"
down_revision: str | Sequence[str] | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("issued_certs") as batch_op:
        batch_op.add_column(
            sa.Column("ca_environment", sa.String(length=64), nullable=True)
        )
        batch_op.add_column(
            sa.Column("account_url", sa.String(length=1024), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                "ari_replace_attempted_at",
                sa.DateTime(timezone=True),
                nullable=True,
            )
        )
        batch_op.add_column(
            sa.Column(
                "ari_replace_rejected_at",
                sa.DateTime(timezone=True),
                nullable=True,
            )
        )

    with op.batch_alter_table("rate_limit_buckets") as batch_op:
        batch_op.add_column(
            sa.Column("request_id", sa.String(length=64), nullable=True)
        )
        batch_op.add_column(
            sa.Column("replaces_cert_id", sa.String(length=255), nullable=True)
        )
        batch_op.create_foreign_key(
            "fk_rate_limit_buckets_request_id_certificate_requests",
            "certificate_requests",
            ["request_id"],
            ["id"],
        )
        batch_op.create_index("ix_rate_limit_buckets_request_id", ["request_id"])


def downgrade() -> None:
    with op.batch_alter_table("rate_limit_buckets") as batch_op:
        batch_op.drop_index("ix_rate_limit_buckets_request_id")
        batch_op.drop_constraint(
            "fk_rate_limit_buckets_request_id_certificate_requests",
            type_="foreignkey",
        )
        batch_op.drop_column("replaces_cert_id")
        batch_op.drop_column("request_id")

    with op.batch_alter_table("issued_certs") as batch_op:
        batch_op.drop_column("ari_replace_rejected_at")
        batch_op.drop_column("ari_replace_attempted_at")
        batch_op.drop_column("account_url")
        batch_op.drop_column("ca_environment")
