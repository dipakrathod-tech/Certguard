from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from certguard.protocol import (
    PROTOCOL_VERSION,
    CsrDirective,
    CsrSubmitted,
    DeployDirective,
    DeploymentReported,
    DesiredAgentState,
    InstanceDesiredState,
    ProtocolValidationError,
    UnsupportedProtocolVersionError,
    export_json_schema,
    parse_agent_message,
    parse_controller_message,
)

SAMPLE_SHA256 = "a" * 64
SAMPLE_CERT_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
SAMPLE_CSR_PEM = (
    "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n"
)


def _validator() -> Draft202012Validator:
    return Draft202012Validator(
        export_json_schema(),
        format_checker=Draft202012Validator.FORMAT_CHECKER,
    )


def _sample_desired_state() -> DesiredAgentState:
    return DesiredAgentState(
        instances=(
            InstanceDesiredState(
                instance_id="edge-nginx.prod_1",
                csr=CsrDirective(
                    generation=2,
                    identifiers=("example.com", "*.example.com"),
                    key_algorithm="ecdsa-p256",
                    rekey=True,
                ),
                deploy=DeployDirective(
                    generation=1,
                    deployment_epoch=3,
                    revision="rev-0001.a",
                    fullchain_pem=SAMPLE_CERT_PEM,
                    adapter="nginx",
                    listen_address="0.0.0.0",
                    listen_port=443,
                    sni_hostname="example.com",
                ),
            ),
            InstanceDesiredState(
                instance_id="api-edge",
                csr=CsrDirective(
                    generation=1,
                    identifiers=("api.example.com",),
                    key_algorithm="rsa-2048",
                    rekey=False,
                ),
            ),
        ),
    )


def _sample_csr_submitted() -> CsrSubmitted:
    return CsrSubmitted(
        instance_id="edge-nginx.prod_1",
        generation=2,
        csr_pem=SAMPLE_CSR_PEM,
        public_key_spki_sha256=SAMPLE_SHA256,
    )


def _sample_deployment_verified() -> DeploymentReported:
    return DeploymentReported(
        instance_id="edge-nginx.prod_1",
        generation=1,
        deployment_epoch=3,
        outcome="verified",
        observed_revision="rev-0001.a",
        served_fingerprint_sha256=SAMPLE_SHA256,
        cert_not_after=datetime(2027, 3, 1, 12, 0, tzinfo=timezone.utc),
        logs="nginx reload ok",
    )


def test_exported_schema_is_valid_draft_2020_12_deterministic_and_excludes_http01() -> None:
    first = export_json_schema()
    second = export_json_schema()

    Draft202012Validator.check_schema(first)
    assert first["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert first["title"] == "CertguardProtocol"

    first_json = json.dumps(first, sort_keys=True)
    second_json = json.dumps(second, sort_keys=True)
    assert first_json == second_json
    assert "http-01" not in first_json.lower()

    assert {
        "DesiredAgentState",
        "InstanceDesiredState",
        "CsrDirective",
        "DeployDirective",
        "CsrSubmitted",
        "DeploymentReported",
    }.issubset(first["$defs"])


@pytest.mark.parametrize(
    ("message", "parser"),
    [
        (_sample_desired_state(), parse_controller_message),
        (_sample_csr_submitted(), parse_agent_message),
        (_sample_deployment_verified(), parse_agent_message),
        (
            DeploymentReported(
                instance_id="edge-1",
                generation=1,
                deployment_epoch=2,
                outcome="skipped_stale",
            ),
            parse_agent_message,
        ),
        (
            DeploymentReported(
                instance_id="edge-1",
                generation=1,
                deployment_epoch=2,
                outcome="rejected_validation",
                logs="nginx -t failed",
            ),
            parse_agent_message,
        ),
        (
            DeploymentReported(
                instance_id="edge-1",
                generation=1,
                deployment_epoch=2,
                outcome="rolled_back",
                logs="probe timed out",
            ),
            parse_agent_message,
        ),
    ],
)
def test_round_trip_messages_match_parser_and_json_schema(
    message: DesiredAgentState | CsrSubmitted | DeploymentReported,
    parser: Any,
) -> None:
    validator = _validator()
    raw_json = message.model_dump_json()
    decoded = json.loads(raw_json)

    validator.validate(decoded)
    assert parser(raw_json) == message
    assert parser(raw_json.encode("utf-8")) == message
    assert parser(decoded) == message


def test_desired_state_defaults_protocol_version_when_omitted() -> None:
    payload = {"type": "desired_state", "instances": []}
    _validator().validate(payload)
    parsed = parse_controller_message(payload)
    assert parsed.protocol_version == PROTOCOL_VERSION
    assert parsed.instances == ()


@pytest.mark.parametrize("bad_version", [0, 2, "1", True, None])
def test_desired_state_rejects_unsupported_protocol_version(bad_version: Any) -> None:
    payload = {
        "type": "desired_state",
        "protocol_version": bad_version,
        "instances": [],
    }
    assert not _validator().is_valid(payload)
    with pytest.raises(UnsupportedProtocolVersionError):
        parse_controller_message(payload)


@pytest.mark.parametrize(
    ("payload", "parser"),
    [
        (
            {
                "type": "desired_state",
                "protocol_version": 1,
                "instances": [],
                "extra": "nope",
            },
            parse_controller_message,
        ),
        (
            {
                "type": "csr_submitted",
                "instance_id": "../escape",
                "generation": 1,
                "csr_pem": SAMPLE_CSR_PEM,
                "public_key_spki_sha256": SAMPLE_SHA256,
            },
            parse_agent_message,
        ),
        (
            {
                "type": "csr_submitted",
                "instance_id": "..",
                "generation": 1,
                "csr_pem": SAMPLE_CSR_PEM,
                "public_key_spki_sha256": SAMPLE_SHA256,
            },
            parse_agent_message,
        ),
        (
            {
                "type": "csr_submitted",
                "instance_id": ".",
                "generation": 1,
                "csr_pem": SAMPLE_CSR_PEM,
                "public_key_spki_sha256": SAMPLE_SHA256,
            },
            parse_agent_message,
        ),
        (
            {
                "type": "csr_submitted",
                "instance_id": "web-1",
                "generation": 1,
                "csr_pem": SAMPLE_CSR_PEM,
                "public_key_spki_sha256": "A" * 64,
            },
            parse_agent_message,
        ),
        (
            {
                "type": "csr_submitted",
                "instance_id": "web-1",
                "generation": 1,
                "csr_pem": SAMPLE_CSR_PEM,
                "public_key_spki_sha256": "abc123",
            },
            parse_agent_message,
        ),
        (
            {
                "type": "csr_submitted",
                "instance_id": "web-1",
                "generation": 1,
                "csr_pem": "not a csr",
                "public_key_spki_sha256": SAMPLE_SHA256,
            },
            parse_agent_message,
        ),
        (
            {
                "type": "deployment_reported",
                "instance_id": "web-1",
                "generation": 1,
                "deployment_epoch": 0,
                "outcome": "skipped_stale",
            },
            parse_agent_message,
        ),
        (
            {
                "type": "deployment_reported",
                "instance_id": "web-1",
                "generation": 1,
                "deployment_epoch": 1,
                "outcome": "http-01",
            },
            parse_agent_message,
        ),
        (
            {
                "type": "deployment_reported",
                "instance_id": "web-1",
                "generation": 1,
                "deployment_epoch": 1,
                "outcome": "bogus",
            },
            parse_agent_message,
        ),
        (
            {
                "type": "deployment_reported",
                "instance_id": "web-1",
                "generation": 1,
                "deployment_epoch": 1,
                "outcome": "verified",
            },
            parse_agent_message,
        ),
        (
            {
                "type": "deployment_reported",
                "instance_id": "web-1",
                "generation": 1,
                "deployment_epoch": 1,
                "outcome": "verified",
                "observed_revision": "rev-1",
                "served_fingerprint_sha256": SAMPLE_SHA256,
                "cert_not_after": None,
            },
            parse_agent_message,
        ),
        (
            {
                "type": "deployment_reported",
                "instance_id": "web-1",
                "generation": 1,
                "deployment_epoch": 1,
                "outcome": "skipped_stale",
                "observed_revision": "../bad",
            },
            parse_agent_message,
        ),
        (
            {
                "type": "desired_state",
                "protocol_version": 1,
                "instances": [
                    {
                        "instance_id": "web-1",
                        "deploy": {
                            "generation": 1,
                            "deployment_epoch": 0,
                            "revision": "rev-1",
                            "fullchain_pem": SAMPLE_CERT_PEM,
                            "adapter": "nginx",
                            "listen_address": "0.0.0.0",
                            "listen_port": 443,
                            "sni_hostname": "example.com",
                        },
                    }
                ],
            },
            parse_controller_message,
        ),
        (
            {
                "type": "desired_state",
                "protocol_version": 1,
                "instances": [
                    {
                        "instance_id": "web-1",
                        "deploy": {
                            "generation": 1,
                            "deployment_epoch": 1,
                            "revision": "../rev",
                            "fullchain_pem": SAMPLE_CERT_PEM,
                            "adapter": "nginx",
                            "listen_address": "0.0.0.0",
                            "listen_port": 443,
                            "sni_hostname": "example.com",
                        },
                    }
                ],
            },
            parse_controller_message,
        ),
        (
            {
                "type": "desired_state",
                "protocol_version": 1,
                "instances": [
                    {
                        "instance_id": "web-1",
                        "deploy": {
                            "generation": 1,
                            "deployment_epoch": 1,
                            "revision": "rev-1",
                            "fullchain_pem": "not a cert",
                            "adapter": "nginx",
                            "listen_address": "0.0.0.0",
                            "listen_port": 443,
                            "sni_hostname": "example.com",
                        },
                    }
                ],
            },
            parse_controller_message,
        ),
        (
            {
                "type": "desired_state",
                "protocol_version": 1,
                "instances": [
                    {
                        "instance_id": "web-1",
                        "deploy": {
                            "generation": 1,
                            "deployment_epoch": 1,
                            "revision": "rev-1",
                            "fullchain_pem": SAMPLE_CERT_PEM,
                            "adapter": "nginx",
                            "listen_address": "0.0.0.0",
                            "listen_port": 65536,
                            "sni_hostname": "example.com",
                        },
                    }
                ],
            },
            parse_controller_message,
        ),
        (
            {
                "type": "desired_state",
                "protocol_version": 1,
                "instances": [
                    {
                        "instance_id": "web-1",
                        "csr": {
                            "generation": 1,
                            "identifiers": ["bad host.example.com"],
                        },
                    }
                ],
            },
            parse_controller_message,
        ),
        (
            {
                "type": "desired_state",
                "protocol_version": 1,
                "instances": [
                    {
                        "instance_id": "web-1",
                        "deploy": {
                            "generation": 1,
                            "deployment_epoch": 1,
                            "revision": "rev-1",
                            "fullchain_pem": SAMPLE_CERT_PEM,
                            "adapter": "   ",
                            "listen_address": "0.0.0.0",
                            "listen_port": 443,
                            "sni_hostname": "example.com",
                        },
                    }
                ],
            },
            parse_controller_message,
        ),
        (
            {
                "type": "desired_state",
                "protocol_version": 1,
                "instances": [
                    {
                        "instance_id": "web-1",
                        "csr": {
                            "generation": 1,
                            "identifiers": ["example.com"],
                            "challenge_method": "http-01",
                        },
                    }
                ],
            },
            parse_controller_message,
        ),
    ],
)
def test_invalid_payloads_fail_both_parser_and_json_schema(
    payload: dict[str, Any],
    parser: Any,
) -> None:
    assert not _validator().is_valid(payload)
    with pytest.raises(ProtocolValidationError):
        parser(payload)


def test_duplicate_instance_id_is_rejected() -> None:
    payload = {
        "type": "desired_state",
        "protocol_version": 1,
        "instances": [
            {"instance_id": "web-1"},
            {"instance_id": "web-1"},
        ],
    }
    with pytest.raises(ProtocolValidationError):
        parse_controller_message(payload)


def test_naive_datetime_and_malformed_json_are_rejected() -> None:
    naive = {
        "type": "deployment_reported",
        "instance_id": "web-1",
        "generation": 1,
        "deployment_epoch": 1,
        "outcome": "verified",
        "observed_revision": "rev-1",
        "served_fingerprint_sha256": SAMPLE_SHA256,
        "cert_not_after": "2027-03-01T12:00:00",
    }
    with pytest.raises(ProtocolValidationError):
        parse_agent_message(naive)

    for raw in ("{not json", "[]", '"hello"', '{"type": "unknown"}', '{"val": NaN}'):
        with pytest.raises(ProtocolValidationError):
            parse_agent_message(raw)
        with pytest.raises(ProtocolValidationError):
            parse_controller_message(raw)


def test_importing_protocol_does_not_load_heavy_runtime_dependencies() -> None:
    check = (
        "import sys, certguard.protocol; "
        "forbidden = {'sqlalchemy', 'fastapi', 'aiosqlite'}; "
        "loaded = sorted(m for m in forbidden if m in sys.modules); "
        "assert not loaded, loaded"
    )
    result = subprocess.run(
        [sys.executable, "-c", check],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout


def test_trailing_newline_in_path_segment_and_cross_direction_messages_rejected() -> None:
    with pytest.raises(ProtocolValidationError):
        parse_agent_message(
            {
                "type": "csr_submitted",
                "instance_id": "web-1\n",
                "generation": 1,
                "csr_pem": SAMPLE_CSR_PEM,
                "public_key_spki_sha256": SAMPLE_SHA256,
            }
        )
    with pytest.raises(ProtocolValidationError):
        parse_agent_message(_sample_desired_state().model_dump(mode="json"))
    with pytest.raises(ProtocolValidationError):
        parse_controller_message(_sample_csr_submitted().model_dump(mode="json"))
