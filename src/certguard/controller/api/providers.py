from __future__ import annotations

from typing import Any
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from certguard.controller.config import ControllerConfig
from certguard.controller.crypto import SecretBox, SecretBoxError
from certguard.controller.db.models import AuditLog, ControllerSettings, utc_now
from certguard.controller.db.store import Store
from certguard.controller.dns.caa import (
    CaaInvalidInputError,
    CaaLookupError,
    check_caa_preflight,
)
from certguard.controller.dns.cloudflare import CloudflareDnsSolver
from certguard.controller.dns.solver import DnsConfigError, validate_dns_hostname
from certguard.controller.loops.issuance import IssuanceLoop
from certguard.controller.notify import (
    WEBHOOK_URL_CONTEXT,
    WebhookNotifier,
    validate_webhook_url,
)
from certguard.controller.projections import mask_webhook_url

router = APIRouter(prefix="/api/providers")

CLOUDFLARE_TOKEN_CONTEXT = b"certguard:cloudflare:api-token"
_OPERATOR_ACTOR = "controller:operator"


class DelegatedCnameRuleDto(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_suffix: str = Field(min_length=1, max_length=255)
    target_zone: str = Field(min_length=1, max_length=255)

    @field_validator("source_suffix", "target_zone")
    @classmethod
    def _clean_dns(cls, value: str) -> str:
        try:
            return validate_dns_hostname(
                value,
                field_name="delegated CNAME domain",
                allow_wildcard=False,
            )
        except DnsConfigError as exc:
            raise ValueError(str(exc)) from exc


class ProviderSettingsDto(BaseModel):
    cloudflare_api_token_configured: bool
    cloudflare_zone_id: str | None
    delegated_cname_rules: list[DelegatedCnameRuleDto]
    caa_preflight_default_enabled: bool
    webhook_configured: bool
    webhook_url_masked: str | None
    ca_domain: str
    acme_directory_url: str | None
    acme_configured: bool
    solver_configured: bool
    updated_at: str | None


class ProviderSettingsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cloudflare_api_token: str | None = None
    cloudflare_zone_id: str | None = Field(default=None, max_length=255)
    delegated_cname_rules: list[DelegatedCnameRuleDto] | None = None
    caa_preflight_default_enabled: bool | None = None
    webhook_url: str | None = Field(default=None, max_length=1024)

    @model_validator(mode="before")
    @classmethod
    def _reject_non_nullable_nulls(cls, data: Any) -> Any:
        if isinstance(data, dict):
            for field in ("delegated_cname_rules", "caa_preflight_default_enabled"):
                if field in data and data[field] is None:
                    raise ValueError(f"{field} must not be null")
        return data

    @field_validator("cloudflare_api_token")
    @classmethod
    def _clean_cf_token(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("value must not be blank; pass null to clear")
        if any(ch.isspace() or ord(ch) < 33 or ord(ch) >= 127 for ch in cleaned):
            raise ValueError("cloudflare_api_token must contain only printable ASCII characters")
        return cleaned

    @field_validator("cloudflare_zone_id")
    @classmethod
    def _clean_cf_zone_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("value must not be blank; pass null to clear")
        if any(
            ch.isspace() or ord(ch) < 33 or ord(ch) >= 127 or ch in "/?#\\"
            for ch in cleaned
        ):
            raise ValueError("cloudflare_zone_id contains invalid characters")
        return cleaned

    @field_validator("webhook_url")
    @classmethod
    def _validate_opt_webhook(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_webhook_url(value)


class CaaCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifier: str = Field(min_length=1, max_length=255)
    ca_domain: str | None = Field(default=None, max_length=255)
    expected_account_uri: str | None = Field(default=None, max_length=1024)


class CaaRecordDto(BaseModel):
    flags: int
    tag: str
    value: str
    owner_name: str
    parameters: list[list[str]]


class CaaCheckResponse(BaseModel):
    identifier: str
    allowed: bool
    dnssec_active: bool
    matched_domain: str | None
    effective_tag: str | None
    records: list[CaaRecordDto]
    guidance: list[str]
    reason: str | None


class WebhookTestResponse(BaseModel):
    ok: bool
    status_code: int | None
    error: str | None


def _require_secret_box(request: Request) -> SecretBox:
    box: SecretBox | None = getattr(request.app.state, "secret_box", None)
    if box is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SecretBox is not configured on this controller",
        )
    return box


def _build_dto(
    row: ControllerSettings | None,
    *,
    config: ControllerConfig,
    secret_box: SecretBox | None,
    acme_configured: bool,
    solver_configured: bool,
) -> ProviderSettingsDto:
    masked_webhook: str | None = None
    if row is not None and row.webhook_url_enc is not None and secret_box is not None:
        try:
            raw_url = secret_box.decrypt(
                row.webhook_url_enc,
                context=WEBHOOK_URL_CONTEXT,
            ).decode("utf-8")
            masked_webhook = mask_webhook_url(raw_url)
        except (SecretBoxError, UnicodeDecodeError):
            masked_webhook = "[unreadable]"

    rules = [
        DelegatedCnameRuleDto.model_validate(item)
        for item in (row.delegated_cname_rules_json if row is not None else [])
    ]
    return ProviderSettingsDto(
        cloudflare_api_token_configured=(
            row is not None and row.cloudflare_api_token_enc is not None
        ),
        cloudflare_zone_id=row.cloudflare_zone_id if row is not None else None,
        delegated_cname_rules=rules,
        caa_preflight_default_enabled=(
            row.caa_preflight_default_enabled if row is not None else True
        ),
        webhook_configured=row is not None and row.webhook_url_enc is not None,
        webhook_url_masked=masked_webhook,
        ca_domain=config.ca_domain,
        acme_directory_url=config.acme_directory_url,
        acme_configured=acme_configured,
        solver_configured=solver_configured,
        updated_at=row.updated_at.isoformat() if row is not None else None,
    )


@router.get("", response_model=ProviderSettingsDto)
async def get_provider_settings(request: Request) -> ProviderSettingsDto:
    store: Store = request.app.state.store
    config: ControllerConfig = request.app.state.config
    secret_box: SecretBox | None = getattr(request.app.state, "secret_box", None)
    acme_configured = getattr(request.app.state, "acme", None) is not None
    solver_configured = getattr(request.app.state, "solver", None) is not None

    async with store.read() as session:
        row = await session.get(ControllerSettings, "default")
    return _build_dto(
        row,
        config=config,
        secret_box=secret_box,
        acme_configured=acme_configured,
        solver_configured=solver_configured,
    )


@router.put("", response_model=ProviderSettingsDto)
async def update_provider_settings(
    payload: ProviderSettingsUpdateRequest,
    request: Request,
) -> ProviderSettingsDto:
    store: Store = request.app.state.store
    config: ControllerConfig = request.app.state.config
    issuance_loop: IssuanceLoop | None = getattr(request.app.state, "issuance_loop", None)
    secret_box: SecretBox | None = getattr(request.app.state, "secret_box", None)
    fields = payload.model_fields_set

    if (
        ("cloudflare_api_token" in fields and payload.cloudflare_api_token is not None)
        or ("webhook_url" in fields and payload.webhook_url is not None)
    ):
        secret_box = _require_secret_box(request)

    now = utc_now()
    updated_fields: list[str] = []
    solver_token: str | None = None
    solver_zone_id: str | None = None

    async with store.write() as session:
        row = await session.get(ControllerSettings, "default")
        if row is None:
            row = ControllerSettings(
                id="default",
                delegated_cname_rules_json=[],
                caa_preflight_default_enabled=True,
                updated_at=now,
            )
            session.add(row)

        if "cloudflare_api_token" in fields:
            updated_fields.append("cloudflare_api_token")
            if payload.cloudflare_api_token is None:
                row.cloudflare_api_token_enc = None
            else:
                assert secret_box is not None
                row.cloudflare_api_token_enc = secret_box.encrypt(
                    payload.cloudflare_api_token.encode("utf-8"),
                    context=CLOUDFLARE_TOKEN_CONTEXT,
                )
        if "cloudflare_zone_id" in fields:
            updated_fields.append("cloudflare_zone_id")
            row.cloudflare_zone_id = payload.cloudflare_zone_id
        if "delegated_cname_rules" in fields and payload.delegated_cname_rules is not None:
            updated_fields.append("delegated_cname_rules")
            row.delegated_cname_rules_json = [
                rule.model_dump() for rule in payload.delegated_cname_rules
            ]
        if (
            "caa_preflight_default_enabled" in fields
            and payload.caa_preflight_default_enabled is not None
        ):
            updated_fields.append("caa_preflight_default_enabled")
            row.caa_preflight_default_enabled = payload.caa_preflight_default_enabled
        if "webhook_url" in fields:
            updated_fields.append("webhook_url")
            if payload.webhook_url is None:
                row.webhook_url_enc = None
            else:
                assert secret_box is not None
                row.webhook_url_enc = secret_box.encrypt(
                    payload.webhook_url.encode("utf-8"),
                    context=WEBHOOK_URL_CONTEXT,
                )

        if updated_fields:
            row.updated_at = now
            session.add(
                AuditLog(
                    id=uuid4().hex,
                    actor=_OPERATOR_ACTOR,
                    entity_type="controller_settings",
                    entity_id="default",
                    event_type="provider_settings_updated",
                    detail_json={"updated_fields": updated_fields},
                    created_at=now,
                )
            )

        if row.cloudflare_api_token_enc is not None and secret_box is not None:
            try:
                solver_token = secret_box.decrypt(
                    row.cloudflare_api_token_enc,
                    context=CLOUDFLARE_TOKEN_CONTEXT,
                ).decode("utf-8")
                solver_zone_id = row.cloudflare_zone_id
            except (SecretBoxError, UnicodeDecodeError) as exc:
                if "cloudflare_zone_id" in fields:
                    raise HTTPException(
                        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                        detail="failed to decrypt stored Cloudflare API token",
                    ) from exc
                solver_token = None

    if "cloudflare_api_token" in fields or "cloudflare_zone_id" in fields:
        apply_solver = getattr(request.app.state, "apply_solver", None)
        old_solver = getattr(request.app.state, "solver", None)
        new_solver: CloudflareDnsSolver | None = None
        cleared_token = (
            "cloudflare_api_token" in fields and payload.cloudflare_api_token is None
        )
        should_swap = False
        if cleared_token:
            should_swap = True
        elif solver_token is not None:
            new_solver = CloudflareDnsSolver(solver_token, zone_id=solver_zone_id)
            should_swap = True

        if should_swap:
            if apply_solver is not None:
                apply_solver(new_solver)
            else:
                request.app.state.solver = new_solver
                if issuance_loop is not None:
                    issuance_loop.set_solver(new_solver)
            if old_solver is not None and old_solver is not new_solver:
                aclose = getattr(old_solver, "aclose", None)
                if callable(aclose):
                    await aclose()

    return _build_dto(
        row,
        config=config,
        secret_box=secret_box,
        acme_configured=getattr(request.app.state, "acme", None) is not None,
        solver_configured=getattr(request.app.state, "solver", None) is not None,
    )


@router.post("/caa-check", response_model=CaaCheckResponse)
async def run_caa_check(payload: CaaCheckRequest, request: Request) -> CaaCheckResponse:
    config: ControllerConfig = request.app.state.config
    resolver: Any = getattr(request.app.state, "caa_resolver", None)
    try:
        result = await check_caa_preflight(
            payload.identifier,
            ca_domain=config.ca_domain if payload.ca_domain is None else payload.ca_domain,
            challenge_method="dns-01",
            expected_account_uri=payload.expected_account_uri,
            resolver=resolver,
        )
    except CaaInvalidInputError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except CaaLookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc

    return CaaCheckResponse(
        identifier=result.identifier,
        allowed=result.allowed,
        dnssec_active=result.dnssec_active,
        matched_domain=result.matched_domain,
        effective_tag=result.effective_tag,
        records=[
            CaaRecordDto(
                flags=rec.flags,
                tag=rec.tag,
                value=rec.value,
                owner_name=rec.owner_name,
                parameters=[[k, v] for k, v in rec.parameters],
            )
            for rec in result.records
        ],
        guidance=list(result.guidance),
        reason=result.reason,
    )


@router.post("/webhook/test", response_model=WebhookTestResponse)
async def test_webhook(request: Request) -> WebhookTestResponse:
    store: Store = request.app.state.store
    notifier: WebhookNotifier = request.app.state.notifier
    secret_box = _require_secret_box(request)

    async with store.read() as session:
        row = await session.get(ControllerSettings, "default")
    if row is None or row.webhook_url_enc is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="no webhook URL is configured",
        )
    try:
        webhook_url = secret_box.decrypt(
            row.webhook_url_enc,
            context=WEBHOOK_URL_CONTEXT,
        ).decode("utf-8")
    except (SecretBoxError, UnicodeDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="failed to decrypt configured webhook URL",
        ) from exc

    result = await notifier.send(
        webhook_url,
        event_type="webhook_test",
        summary="Certguard webhook test alert",
        detail={"actor": _OPERATOR_ACTOR},
    )
    now = utc_now()
    async with store.write() as session:
        session.add(
            AuditLog(
                id=uuid4().hex,
                actor=_OPERATOR_ACTOR,
                entity_type="controller_settings",
                entity_id="default",
                event_type="webhook_test_sent",
                detail_json={
                    "ok": result.ok,
                    "status_code": result.status_code,
                    "error": result.error,
                },
                created_at=now,
            )
        )
    return WebhookTestResponse(
        ok=result.ok,
        status_code=result.status_code,
        error=result.error,
    )
