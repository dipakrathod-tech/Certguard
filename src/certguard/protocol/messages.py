from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Annotated, Any, Final, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from certguard.protocol.errors import (
    ProtocolValidationError,
    UnsupportedProtocolVersionError,
)

PROTOCOL_VERSION: Final[int] = 1

KeyAlgorithm = Literal["ecdsa-p256", "rsa-2048"]
DeploymentOutcome = Literal[
    "verified",
    "rolled_back",
    "rejected_validation",
    "skipped_stale",
]

# Lookahead-free pattern so JSON Schema consumers (including Go RE2) accept it directly.
_SAFE_PATH_SEGMENT_PATTERN: Final[str] = (
    r"^(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\.[A-Za-z0-9_-][A-Za-z0-9._-]*|\.\.[A-Za-z0-9._-]+)$"
)
_SHA256_HEX_PATTERN: Final[str] = r"^[0-9a-f]{64}$"
_CERT_PEM_PATTERN: Final[str] = r"-----BEGIN CERTIFICATE-----"
_CSR_PEM_PATTERN: Final[str] = r"-----BEGIN CERTIFICATE REQUEST-----"


def _require_timezone_aware(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must include a timezone offset")
    return value.astimezone(timezone.utc)


def _reject_non_standard_json_constant(token: str) -> Any:
    raise ProtocolValidationError(f"non-standard JSON constant: {token}")


SafePathSegment = Annotated[
    str,
    StringConstraints(min_length=1, pattern=_SAFE_PATH_SEGMENT_PATTERN),
]
Sha256Hex = Annotated[
    str,
    StringConstraints(pattern=_SHA256_HEX_PATTERN),
]
ListenPort = Annotated[int, Field(ge=1, le=65535)]
NonEmptyStr = Annotated[str, StringConstraints(min_length=1, pattern=r"\S")]
IdentifierStr = Annotated[str, StringConstraints(min_length=1, pattern=r"^\S+$")]
CertificatePem = Annotated[
    str,
    StringConstraints(min_length=1, pattern=_CERT_PEM_PATTERN),
]
CsrPem = Annotated[
    str,
    StringConstraints(min_length=1, pattern=_CSR_PEM_PATTERN),
]
UtcDatetime = Annotated[datetime, AfterValidator(_require_timezone_aware)]


class _ProtocolModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CsrDirective(_ProtocolModel):
    generation: int = Field(ge=1)
    identifiers: tuple[IdentifierStr, ...] = Field(min_length=1)
    key_algorithm: KeyAlgorithm = "ecdsa-p256"
    rekey: bool = True


class DeployDirective(_ProtocolModel):
    generation: int = Field(ge=1)
    deployment_epoch: int = Field(ge=1)
    revision: SafePathSegment
    fullchain_pem: CertificatePem
    adapter: NonEmptyStr
    listen_address: NonEmptyStr
    listen_port: ListenPort
    sni_hostname: NonEmptyStr


class InstanceDesiredState(_ProtocolModel):
    instance_id: SafePathSegment
    csr: CsrDirective | None = None
    deploy: DeployDirective | None = None


class DesiredAgentState(_ProtocolModel):
    type: Literal["desired_state"] = "desired_state"
    protocol_version: Literal[1] = 1
    instances: tuple[InstanceDesiredState, ...] = ()

    @model_validator(mode="after")
    def _reject_duplicate_instance_ids(self) -> Self:
        seen: set[str] = set()
        for instance in self.instances:
            if instance.instance_id in seen:
                raise ValueError(f"duplicate instance_id: {instance.instance_id}")
            seen.add(instance.instance_id)
        return self


class CsrSubmitted(_ProtocolModel):
    type: Literal["csr_submitted"] = "csr_submitted"
    instance_id: SafePathSegment
    generation: int = Field(ge=1)
    csr_pem: CsrPem
    public_key_spki_sha256: Sha256Hex


class DeploymentReported(_ProtocolModel):
    # Mirror the verified-outcome invariant in JSON Schema so non-Python validators enforce it too.
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "if": {
                "properties": {"outcome": {"const": "verified"}},
                "required": ["outcome"],
            },
            "then": {
                "required": [
                    "observed_revision",
                    "served_fingerprint_sha256",
                    "cert_not_after",
                ],
                "properties": {
                    "observed_revision": {"type": "string"},
                    "served_fingerprint_sha256": {"type": "string"},
                    "cert_not_after": {"type": "string"},
                },
            },
        },
    )

    type: Literal["deployment_reported"] = "deployment_reported"
    instance_id: SafePathSegment
    generation: int = Field(ge=1)
    deployment_epoch: int = Field(ge=1)
    outcome: DeploymentOutcome
    observed_revision: SafePathSegment | None = None
    served_fingerprint_sha256: Sha256Hex | None = None
    cert_not_after: UtcDatetime | None = None
    logs: str = ""

    @model_validator(mode="after")
    def _require_verified_observation(self) -> Self:
        if self.outcome == "verified":
            missing = [
                name
                for name in (
                    "observed_revision",
                    "served_fingerprint_sha256",
                    "cert_not_after",
                )
                if getattr(self, name) is None
            ]
            if missing:
                raise ValueError(
                    f"outcome 'verified' requires non-null fields: {', '.join(missing)}"
                )
        return self


AgentMessage = Annotated[
    CsrSubmitted | DeploymentReported,
    Field(discriminator="type"),
]
ControllerMessage = DesiredAgentState
ProtocolMessage = Annotated[
    DesiredAgentState | CsrSubmitted | DeploymentReported,
    Field(discriminator="type"),
]

_AGENT_MESSAGE_ADAPTER: Final[TypeAdapter[CsrSubmitted | DeploymentReported]] = (
    TypeAdapter(AgentMessage)
)
_PROTOCOL_MESSAGE_ADAPTER: Final[
    TypeAdapter[DesiredAgentState | CsrSubmitted | DeploymentReported]
] = TypeAdapter(ProtocolMessage)


def _decode_mapping(raw: str | bytes | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(raw, (str, bytes)):
        try:
            decoded = json.loads(
                raw,
                parse_constant=_reject_non_standard_json_constant,
            )
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ProtocolValidationError(f"invalid JSON payload: {exc}") from exc
    elif isinstance(raw, Mapping):
        decoded = raw
    else:
        raise ProtocolValidationError("protocol message must be JSON text, bytes, or a mapping")

    if not isinstance(decoded, Mapping):
        raise ProtocolValidationError("protocol message must be a JSON object")
    return decoded


def parse_controller_message(raw: str | bytes | Mapping[str, Any]) -> DesiredAgentState:
    data = _decode_mapping(raw)
    if data.get("type") == "desired_state" and "protocol_version" in data:
        version = data["protocol_version"]
        # Guard against bool because True == 1 in Python.
        if isinstance(version, bool) or not isinstance(version, int) or version != PROTOCOL_VERSION:
            raise UnsupportedProtocolVersionError(
                f"unsupported protocol_version: {version!r}; expected {PROTOCOL_VERSION}"
            )
    try:
        return DesiredAgentState.model_validate(data)
    except ValidationError as exc:
        raise ProtocolValidationError(str(exc)) from exc


def parse_agent_message(
    raw: str | bytes | Mapping[str, Any],
) -> CsrSubmitted | DeploymentReported:
    data = _decode_mapping(raw)
    try:
        return _AGENT_MESSAGE_ADAPTER.validate_python(data)
    except ValidationError as exc:
        raise ProtocolValidationError(str(exc)) from exc


def export_json_schema() -> dict[str, Any]:
    schema = _PROTOCOL_MESSAGE_ADAPTER.json_schema(mode="validation")
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "CertguardProtocol",
        **schema,
    }
