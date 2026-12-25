"""Add controller_settings table and persisted rate-limit override fields on certificate_requests.

Revision ID: 0005_dashboard_settings_and_override
Revises: 0004_agent_prev_mtls_fingerprint
Create Date: 2026-12-25 15:40:00.000000
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_dashboard_settings_and_override"
down_revision: str | Sequence[str] | None = "0004_agent_prev_mtls_fingerprint"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "certificate_requests",
        sa.Column(
            "rate_limit_override_granted_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
    )
    op.add_column(
        "certificate_requests",
        sa.Column(
            "rate_limit_override_actor",
            sa.String(length=128),
            nullable=True,
        ),
    )
    op.create_table(
        "controller_settings",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("cloudflare_api_token_enc", sa.Text(), nullable=True),
        sa.Column("cloudflare_zone_id", sa.String(length=255), nullable=True),
        sa.Column("delegated_cname_rules_json", sa.JSON(), nullable=False),
        sa.Column("caa_preflight_default_enabled", sa.Boolean(), nullable=False),
        sa.Column("webhook_url_enc", sa.Text(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "id = 'default'",
            name=op.f("ck_controller_settings_singleton_default"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_controller_settings")),
    )


def downgrade() -> None:
    op.drop_table("controller_settings")
    op.drop_column("certificate_requests", "rate_limit_override_actor")
    op.drop_column("certificate_requests", "rate_limit_override_granted_at")
