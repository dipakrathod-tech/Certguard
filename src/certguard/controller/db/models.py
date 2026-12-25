from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def utc_now() -> datetime:
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator[datetime]):
    """Stores timezone-aware datetimes normalized to UTC across SQLite and PostgreSQL."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(
        self,
        value: datetime | None,
        dialect: Dialect,
    ) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("UTCDateTime requires a timezone-aware datetime")
        return value.astimezone(UTC)

    def process_result_value(
        self,
        value: datetime | None,
        dialect: Dialect,
    ) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class CertificatePolicy(Base):
    __tablename__ = "certificate_policies"
    __table_args__ = (
        CheckConstraint("challenge_method = 'dns-01'", name="challenge_method_dns_01"),
        CheckConstraint(
            "key_algorithm IN ('ecdsa-p256', 'rsa-2048')",
            name="key_algorithm",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    identifiers: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    ca_environment: Mapped[str] = mapped_column(String(64), nullable=False)
    challenge_method: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="dns-01",
    )
    delegated_cname_target: Mapped[str] = mapped_column(String(255), nullable=False)
    key_algorithm: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="ecdsa-p256",
    )
    rekey: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    caa_check_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )


class Agent(Base):
    __tablename__ = "agents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    mtls_fingerprint: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
    )
    previous_mtls_fingerprint: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )
    previous_mtls_expires_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )
    cert_not_after: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )
    supported_adapters: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )


class AgentJoinToken(Base):
    __tablename__ = "agent_join_tokens"
    __table_args__ = (
        CheckConstraint(
            "bound_agent_id IS NULL OR consumed_at IS NOT NULL",
            name="bound_requires_consumed",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    bound_agent_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("agents.id"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )


class ServerCertificateInstance(Base):
    __tablename__ = "server_certificate_instances"
    __table_args__ = (
        UniqueConstraint(
            "policy_id",
            "agent_id",
            "listen_address",
            "listen_port",
            "sni_hostname",
            name="uq_server_cert_instance_binding",
        ),
        CheckConstraint("desired_generation >= 1", name="desired_gen_ge_1"),
        CheckConstraint("deployment_epoch >= 0", name="deploy_epoch_ge_0"),
        CheckConstraint("observed_generation >= 0", name="obs_gen_ge_0"),
        CheckConstraint("last_attempted_epoch >= 0", name="last_epoch_ge_0"),
        CheckConstraint(
            "listen_port >= 1 AND listen_port <= 65535",
            name="listen_port_range",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    policy_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("certificate_policies.id"),
        nullable=False,
    )
    agent_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("agents.id"),
        nullable=False,
    )
    desired_generation: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
    )
    deployment_epoch: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )
    observed_generation: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )
    observed_revision: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_attempted_epoch: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )
    observed_fingerprint_sha256: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    listen_address: Mapped[str] = mapped_column(String(255), nullable=False)
    listen_port: Mapped[int] = mapped_column(Integer, nullable=False)
    sni_hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    adapter: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )


class CertificateRequest(Base):
    __tablename__ = "certificate_requests"
    __table_args__ = (
        CheckConstraint("generation >= 1", name="generation_ge_1"),
        Index("ix_cert_requests_instance_gen", "instance_id", "generation"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    instance_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey(
            "server_certificate_instances.id",
            name="fk_cert_requests_instance_id",
        ),
        nullable=False,
    )
    generation: Mapped[int] = mapped_column(Integer, nullable=False)
    csr_pem: Mapped[str] = mapped_column(Text, nullable=False)
    public_key_spki_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    submitted_by_agent_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("agents.id"),
        nullable=False,
    )
    rate_limit_override_granted_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )
    rate_limit_override_actor: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )


class Order(Base):
    __tablename__ = "orders"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    request_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("certificate_requests.id"),
        nullable=False,
    )
    order_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    replaces_cert_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    certificate_chain_pem: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )


class Challenge(Base):
    __tablename__ = "challenges"
    __table_args__ = (
        CheckConstraint("challenge_type = 'dns-01'", name="challenge_type_dns_01"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    order_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("orders.id"),
        nullable=False,
    )
    identifier: Mapped[str] = mapped_column(String(255), nullable=False)
    challenge_type: Mapped[str] = mapped_column(String(32), nullable=False)
    token: Mapped[str] = mapped_column(String(255), nullable=False)
    dns_record_name: Mapped[str] = mapped_column(String(255), nullable=False)
    dns_record_value: Mapped[str] = mapped_column(String(255), nullable=False)
    dns_zone_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    dns_record_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )


class IssuedCert(Base):
    __tablename__ = "issued_certs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    instance_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("server_certificate_instances.id"),
        nullable=False,
    )
    order_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("orders.id"),
        nullable=False,
        unique=True,
    )
    cert_id: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    leaf_fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    not_after: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    fullchain_pem: Mapped[str] = mapped_column(Text, nullable=False)
    ari_next_check_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )
    ari_window_start: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )
    ari_window_end: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )
    ari_retry_after: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )
    ari_explanation_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    ca_environment: Mapped[str | None] = mapped_column(String(64), nullable=True)
    account_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    ari_replace_attempted_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )
    ari_replace_rejected_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )


class RateLimitBucket(Base):
    __tablename__ = "rate_limit_buckets"
    __table_args__ = (
        Index(
            "ix_rate_limit_buckets_lookup",
            "identifiers_hash",
            "ca_environment",
            "issued_at",
        ),
        Index("ix_rate_limit_buckets_request_id", "request_id"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    identifiers_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    ca_environment: Mapped[str] = mapped_column(String(64), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    order_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("orders.id"),
        nullable=True,
    )
    request_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("certificate_requests.id"),
        nullable=True,
    )
    replaces_cert_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ari_exempt: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    operator_override: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index(
            "ix_audit_logs_entity_created_at",
            "entity_type",
            "entity_id",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    detail_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )


class ControllerSettings(Base):
    __tablename__ = "controller_settings"
    __table_args__ = (
        CheckConstraint("id = 'default'", name="singleton_default"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default="default")
    cloudflare_api_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    cloudflare_zone_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    delegated_cname_rules_json: Mapped[list[dict[str, str]]] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )
    caa_preflight_default_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )
    webhook_url_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )
