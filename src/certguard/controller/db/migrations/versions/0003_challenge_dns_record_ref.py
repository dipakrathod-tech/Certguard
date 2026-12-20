"""Add persisted DNS record reference columns to challenges.

Revision ID: 0003_challenge_dns_record_ref
Revises: 0002_ari_provenance_and_replace_state
Create Date: 2026-12-24 21:00:00.000000
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_challenge_dns_record_ref"
down_revision: str | Sequence[str] | None = "0002_ari_provenance_and_replace_state"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("challenges") as batch_op:
        batch_op.add_column(
            sa.Column("dns_zone_id", sa.String(length=255), nullable=True)
        )
        batch_op.add_column(
            sa.Column("dns_record_id", sa.String(length=255), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("challenges") as batch_op:
        batch_op.drop_column("dns_record_id")
        batch_op.drop_column("dns_zone_id")
