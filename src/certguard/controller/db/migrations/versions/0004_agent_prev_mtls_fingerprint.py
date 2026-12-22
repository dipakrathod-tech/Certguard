"""Add nullable previous_mtls_fingerprint column to agents for safe reenroll recovery.

Revision ID: 0004_agent_prev_mtls_fingerprint
Revises: 0003_challenge_dns_record_ref
Create Date: 2026-12-25 13:36:00.000000
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_agent_prev_mtls_fingerprint"
down_revision: str | Sequence[str] | None = "0003_challenge_dns_record_ref"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "agents",
        sa.Column("previous_mtls_fingerprint", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "agents",
        sa.Column(
            "previous_mtls_expires_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
    )


def downgrade() -> None:
    op.drop_column("agents", "previous_mtls_expires_at")
    op.drop_column("agents", "previous_mtls_fingerprint")
