from __future__ import annotations

import base64
import hashlib
import json
import ssl
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from cryptography.x509.oid import NameOID

import certguard.controller.acme as acme_pkg
from certguard.controller.acme import (
    ACMEProvider,
    AcmeAccount,
    AcmeAlreadyReplacedError,
    AcmeBadNonceError,
    AcmeChallenge,
    AcmeChallengeResponse,
    AcmeConfigError,
    AcmeDirectory,
    AcmeError,
    AcmeOrder,
    AcmeProtocolError,
    AcmeRateLimitError,
    AcmeSubproblem,
    AcmeTransportError,
    AcmeUnauthorizedError,
    Rfc8555Client,
    generate_account_key_pem,
    parse_retry_after,
    parse_rfc3339_utc,
)

DIRECTORY_URL = "https://acme.example/directory"
NEW_NONCE_URL = "https://acme.example/new-nonce"
NEW_ACCOUNT_URL = "https://acme.example/new-account"
NEW_ORDER_URL = "https://acme.example/new-order"
REVOKE_CERT_URL = "https://acme.example/revoke-cert"
RENEWAL_INFO_URL = "https://acme.example/renewal-info"
ACCOUNT_URL = "https://acme.example/acct/1"
ORDER_URL = "https://acme.example/order/1"
FINALIZE_URL = "https://acme.example/order/1/finalize"
CERT_URL = "https://acme.example/cert/1"
AUTHZ_APEX_URL = "https://acme.example/authz/apex"
AUTHZ_WILDCARD_URL = "https://acme.example/authz/wildcard"
CHAL_APEX_URL = "https://acme.example/chal/apex"
CHAL_WILDCARD_URL = "https://acme.example/chal/wildcard"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    padding = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(f"{value}{padding}".encode("ascii"))


def _independent_thumbprint(account_key_pem: bytes) -> str:
    key = serialization.load_pem_private_key(account_key_pem, password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    nums = key.public_key().public_numbers()
    canonical = json.dumps(
        {
            "crv": "P-256",
            "kty": "EC",
            "x": _b64url(nums.x.to_bytes(32, "big")),
            "y": _b64url(nums.y.to_bytes(32, "big")),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return _b64url(hashlib.sha256(canonical).digest())


def _verify_jws_request(
    request: httpx.Request,
    account_pub: ec.EllipticCurvePublicKey,
    *,
    expected_url: str,
    expected_nonce: str,
    expect_jwk: bool,
    expected_kid: str | None = None,
) -> tuple[dict[str, Any], str, dict[str, Any] | None]:
    assert request.headers["Content-Type"] == "application/jose+json"
    body = json.loads(request.content.decode("utf-8"))
    protected_b64 = body["protected"]
    payload_b64 = body["payload"]
    sig_raw = _b64url_decode(body["signature"])

    assert len(sig_raw) == 64
    r = int.from_bytes(sig_raw[:32], "big")
    s = int.from_bytes(sig_raw[32:], "big")
    der_sig = utils.encode_dss_signature(r, s)
    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")
    account_pub.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))

    protected = json.loads(_b64url_decode(protected_b64).decode("utf-8"))
    assert protected["alg"] == "ES256"
    assert protected["url"] == expected_url
    assert protected["nonce"] == expected_nonce
    if expect_jwk:
        assert "jwk" in protected
        assert "kid" not in protected
    else:
        assert protected["kid"] == expected_kid
        assert "jwk" not in protected

    payload = (
        None
        if payload_b64 == ""
        else json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    )
    return protected, payload_b64, payload


def _make_csr(common_name: str, sans: list[str]) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in sans]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM), csr.public_bytes(
        serialization.Encoding.DER
    )


def _make_self_signed_cert(common_name: str) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc).replace(microsecond=0)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM), cert.public_bytes(
        serialization.Encoding.DER
    )


def _directory_payload(*, include_revoke: bool = True) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "newNonce": NEW_NONCE_URL,
        "newAccount": NEW_ACCOUNT_URL,
        "newOrder": NEW_ORDER_URL,
        "renewalInfo": RENEWAL_INFO_URL,
        "meta": {"externalAccountRequired": False},
    }
    if include_revoke:
        payload["revokeCert"] = REVOKE_CERT_URL
    return payload


def test_package_exports_exclude_ari_and_ratelimit() -> None:
    assert "ari" not in acme_pkg.__all__
    assert "ratelimit" not in acme_pkg.__all__
    assert "AriClient" not in acme_pkg.__all__
    assert "RateLimitGate" not in acme_pkg.__all__
    assert ACMEProvider in acme_pkg.__dict__.values()


def test_parse_retry_after_and_rfc3339_helpers() -> None:
    now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
    assert parse_retry_after(None, now=now) is None
    assert parse_retry_after("", now=now) is None
    assert parse_retry_after("   ", now=now) is None
    assert parse_retry_after("invalid-value", now=now) is None
    assert parse_retry_after("nan", now=now) is None
    assert parse_retry_after("inf", now=now) is None
    assert parse_retry_after("12", now=now) == 12.0
    assert parse_retry_after("1.5", now=now) == 1.5
    assert parse_retry_after("-3", now=now) == 0.0

    future = format_datetime(now + timedelta(seconds=45), usegmt=True)
    past = format_datetime(now - timedelta(seconds=10), usegmt=True)
    assert parse_retry_after(future, now=now) == pytest.approx(45.0)
    assert parse_retry_after(past, now=now) == 0.0

    assert parse_rfc3339_utc(None) is None
    assert parse_rfc3339_utc("") is None
    assert parse_rfc3339_utc("2026-12-25T01:02:03Z") == datetime(
        2026, 12, 25, 1, 2, 3, tzinfo=timezone.utc
    )
    assert parse_rfc3339_utc("2026-12-25T03:02:03+02:00") == datetime(
        2026, 12, 25, 1, 2, 3, tzinfo=timezone.utc
    )
    assert parse_rfc3339_utc("2026-12-25T01:02:03.123456789Z") == datetime(
        2026, 12, 25, 1, 2, 3, 123456, tzinfo=timezone.utc
    )
    with pytest.raises(AcmeProtocolError):
        parse_rfc3339_utc("2026-12-25T01:02:03")
    with pytest.raises(AcmeProtocolError):
        parse_rfc3339_utc("2026-12-25")


async def test_full_issuance_and_revocation_flow_verifies_jws_and_thumbprint() -> None:
    account_key_pem = generate_account_key_pem()
    account_key = serialization.load_pem_private_key(account_key_pem, password=None)
    assert isinstance(account_key, ec.EllipticCurvePrivateKey)
    account_pub = account_key.public_key()
    expected_thumbprint = _independent_thumbprint(account_key_pem)

    csr_pem, csr_der = _make_csr("example.com", ["*.example.com", "example.com"])
    leaf_pem, leaf_der = _make_self_signed_cert("example.com")
    issuer_pem, _ = _make_self_signed_cert("Example Issuer CA")
    fullchain_pem = leaf_pem + issuer_pem
    fullchain_without_trailing_nl = fullchain_pem.rstrip(b"\n")

    nonce_counter = 0
    seen_steps: list[tuple[str, str]] = []
    expected_nonce: str | None = None
    directory_hits = 0

    def next_nonce() -> str:
        nonlocal nonce_counter, expected_nonce
        nonce_counter += 1
        expected_nonce = f"nonce-{nonce_counter}"
        return expected_nonce

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal directory_hits
        seen_steps.append((request.method, str(request.url)))

        if request.method == "GET" and str(request.url) == DIRECTORY_URL:
            directory_hits += 1
            return httpx.Response(200, json=_directory_payload())

        if request.method == "HEAD" and str(request.url) == NEW_NONCE_URL:
            return httpx.Response(204, headers={"Replay-Nonce": next_nonce()})

        assert expected_nonce is not None
        url = str(request.url)

        if url == NEW_ACCOUNT_URL:
            _, _, payload = _verify_jws_request(
                request,
                account_pub,
                expected_url=NEW_ACCOUNT_URL,
                expected_nonce=expected_nonce,
                expect_jwk=True,
            )
            assert payload == {
                "contact": ["mailto:ops@example.com"],
                "termsOfServiceAgreed": True,
            }
            return httpx.Response(
                201,
                headers={"Location": ACCOUNT_URL, "Replay-Nonce": next_nonce()},
                json={"status": "valid", "contact": ["mailto:ops@example.com"]},
            )

        if url == NEW_ORDER_URL:
            _, _, payload = _verify_jws_request(
                request,
                account_pub,
                expected_url=NEW_ORDER_URL,
                expected_nonce=expected_nonce,
                expect_jwk=False,
                expected_kid=ACCOUNT_URL,
            )
            assert payload == {
                "identifiers": [
                    {"type": "dns", "value": "*.example.com"},
                    {"type": "dns", "value": "example.com"},
                ],
                "replaces": "cert-id-abc.123",
            }
            return httpx.Response(
                201,
                headers={
                    "Location": ORDER_URL,
                    "Replay-Nonce": next_nonce(),
                    "Retry-After": "5",
                },
                json={
                    "status": "pending",
                    "expires": "2027-01-01T00:00:00Z",
                    "identifiers": [
                        {"type": "dns", "value": "*.example.com"},
                        {"type": "dns", "value": "example.com"},
                    ],
                    # Intentionally reversed order relative to identifiers.
                    "authorizations": [AUTHZ_APEX_URL, AUTHZ_WILDCARD_URL],
                    "finalize": FINALIZE_URL,
                },
            )

        if url == AUTHZ_APEX_URL:
            _, payload_b64, _ = _verify_jws_request(
                request,
                account_pub,
                expected_url=AUTHZ_APEX_URL,
                expected_nonce=expected_nonce,
                expect_jwk=False,
                expected_kid=ACCOUNT_URL,
            )
            assert payload_b64 == ""
            return httpx.Response(
                200,
                headers={"Replay-Nonce": next_nonce(), "Retry-After": "3"},
                json={
                    "status": "pending",
                    "identifier": {"type": "dns", "value": "example.com"},
                    "wildcard": False,
                    "challenges": [
                        {"type": "http-01", "url": "https://acme.example/h1", "token": "ignored", "status": "pending"},
                        {"type": "dns-01", "url": CHAL_APEX_URL, "token": "tok-apex", "status": "pending"},
                    ],
                },
            )

        if url == AUTHZ_WILDCARD_URL:
            _, payload_b64, _ = _verify_jws_request(
                request,
                account_pub,
                expected_url=AUTHZ_WILDCARD_URL,
                expected_nonce=expected_nonce,
                expect_jwk=False,
                expected_kid=ACCOUNT_URL,
            )
            assert payload_b64 == ""
            return httpx.Response(
                200,
                headers={"Replay-Nonce": next_nonce(), "Retry-After": "7"},
                json={
                    "status": "pending",
                    "identifier": {"type": "dns", "value": "example.com"},
                    "wildcard": True,
                    "challenges": [
                        {
                            "type": "dns-01",
                            "url": CHAL_WILDCARD_URL,
                            "token": "tok-wild",
                            "status": "invalid",
                            "error": {"type": "urn:ietf:params:acme:error:dns", "detail": "NXDOMAIN"},
                        }
                    ],
                },
            )

        if url == CHAL_APEX_URL:
            _, _, payload = _verify_jws_request(
                request,
                account_pub,
                expected_url=CHAL_APEX_URL,
                expected_nonce=expected_nonce,
                expect_jwk=False,
                expected_kid=ACCOUNT_URL,
            )
            assert payload == {}
            return httpx.Response(
                200,
                headers={"Replay-Nonce": next_nonce(), "Retry-After": "4"},
                json={"url": CHAL_APEX_URL, "status": "processing"},
            )

        if url == FINALIZE_URL:
            _, _, payload = _verify_jws_request(
                request,
                account_pub,
                expected_url=FINALIZE_URL,
                expected_nonce=expected_nonce,
                expect_jwk=False,
                expected_kid=ACCOUNT_URL,
            )
            assert payload == {"csr": _b64url(csr_der)}
            # Intentionally omit Location header to verify fallback to order.order_url.
            return httpx.Response(
                200,
                headers={"Replay-Nonce": next_nonce()},
                json={
                    "status": "processing",
                    "identifiers": [
                        {"type": "dns", "value": "*.example.com"},
                        {"type": "dns", "value": "example.com"},
                    ],
                    "authorizations": [AUTHZ_APEX_URL, AUTHZ_WILDCARD_URL],
                    "finalize": FINALIZE_URL,
                },
            )

        if url == ORDER_URL:
            _, payload_b64, _ = _verify_jws_request(
                request,
                account_pub,
                expected_url=ORDER_URL,
                expected_nonce=expected_nonce,
                expect_jwk=False,
                expected_kid=ACCOUNT_URL,
            )
            assert payload_b64 == ""
            return httpx.Response(
                200,
                headers={"Replay-Nonce": next_nonce(), "Retry-After": "2"},
                json={
                    "status": "valid",
                    "expires": "2027-01-01T00:00:00Z",
                    "identifiers": [
                        {"type": "dns", "value": "*.example.com"},
                        {"type": "dns", "value": "example.com"},
                    ],
                    "authorizations": [AUTHZ_APEX_URL, AUTHZ_WILDCARD_URL],
                    "finalize": FINALIZE_URL,
                    "certificate": CERT_URL,
                },
            )

        if url == CERT_URL:
            _, payload_b64, _ = _verify_jws_request(
                request,
                account_pub,
                expected_url=CERT_URL,
                expected_nonce=expected_nonce,
                expect_jwk=False,
                expected_kid=ACCOUNT_URL,
            )
            assert payload_b64 == ""
            assert request.headers["Accept"] == "application/pem-certificate-chain"
            return httpx.Response(
                200,
                headers={
                    "Replay-Nonce": next_nonce(),
                    "Content-Type": "application/pem-certificate-chain",
                },
                content=fullchain_without_trailing_nl,
            )

        if url == REVOKE_CERT_URL:
            _, _, payload = _verify_jws_request(
                request,
                account_pub,
                expected_url=REVOKE_CERT_URL,
                expected_nonce=expected_nonce,
                expect_jwk=False,
                expected_kid=ACCOUNT_URL,
            )
            assert payload == {"certificate": _b64url(leaf_der), "reason": 4}
            return httpx.Response(200, headers={"Replay-Nonce": next_nonce()})

        raise AssertionError(f"unexpected request: {request.method} {url}")

    async with Rfc8555Client(
        DIRECTORY_URL, account_key_pem, transport=httpx.MockTransport(handler)
    ) as client:
        assert client.account_url is None
        directory = await client.get_directory()
        assert directory == AcmeDirectory(
            new_nonce=NEW_NONCE_URL,
            new_account=NEW_ACCOUNT_URL,
            new_order=NEW_ORDER_URL,
            revoke_cert=REVOKE_CERT_URL,
            renewal_info=RENEWAL_INFO_URL,
            external_account_required=False,
        )
        assert await client.get_directory() == directory
        assert directory_hits == 1

        account = await client.create_account(["ops@example.com"])
        assert account == AcmeAccount(
            account_url=ACCOUNT_URL,
            status="valid",
            contacts=("mailto:ops@example.com",),
        )
        assert client.account_url == ACCOUNT_URL

        order = await client.create_order(
            ["*.example.com", "example.com"], replaces_cert_id="cert-id-abc.123"
        )
        assert order == AcmeOrder(
            order_url=ORDER_URL,
            status="pending",
            identifiers=("*.example.com", "example.com"),
            authorizations=(AUTHZ_APEX_URL, AUTHZ_WILDCARD_URL),
            finalize_url=FINALIZE_URL,
            certificate_url=None,
            expires_at=datetime(2027, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
            replaces_cert_id="cert-id-abc.123",
            retry_after_seconds=5.0,
            error=None,
        )

        challenges = await client.get_challenges(order)
        expected_apex_txt = _b64url(
            hashlib.sha256(f"tok-apex.{expected_thumbprint}".encode("ascii")).digest()
        )
        expected_wild_txt = _b64url(
            hashlib.sha256(f"tok-wild.{expected_thumbprint}".encode("ascii")).digest()
        )
        assert challenges == (
            AcmeChallenge(
                identifier="example.com",
                wildcard=False,
                authorization_url=AUTHZ_APEX_URL,
                authorization_status="pending",
                challenge_url=CHAL_APEX_URL,
                challenge_type="dns-01",
                token="tok-apex",
                dns_record_name="_acme-challenge.example.com",
                dns_record_value=expected_apex_txt,
                status="pending",
                retry_after_seconds=3.0,
                error=None,
            ),
            AcmeChallenge(
                identifier="*.example.com",
                wildcard=True,
                authorization_url=AUTHZ_WILDCARD_URL,
                authorization_status="pending",
                challenge_url=CHAL_WILDCARD_URL,
                challenge_type="dns-01",
                token="tok-wild",
                dns_record_name="_acme-challenge.example.com",
                dns_record_value=expected_wild_txt,
                status="invalid",
                retry_after_seconds=7.0,
                error="NXDOMAIN",
            ),
        )

        chal_resp = await client.submit_challenge_ready(challenges[0])
        assert chal_resp == AcmeChallengeResponse(
            challenge_url=CHAL_APEX_URL,
            status="processing",
            retry_after_seconds=4.0,
            error=None,
        )

        finalizing = await client.finalize_order(order, csr_pem)
        assert finalizing.order_url == ORDER_URL
        assert finalizing.status == "processing"
        assert finalizing.replaces_cert_id == "cert-id-abc.123"

        polled = await client.poll_order(ORDER_URL)
        assert polled.status == "valid"
        assert polled.certificate_url == CERT_URL
        assert polled.retry_after_seconds == 2.0

        downloaded = await client.download_certificate(CERT_URL)
        assert downloaded.endswith("\n")
        assert downloaded == fullchain_pem.decode("utf-8")

        await client.revoke_certificate(fullchain_pem, reason=4)

    assert len(seen_steps) == 11


async def test_bad_nonce_retries_and_succeeds() -> None:
    account_key_pem = generate_account_key_pem()
    account_key = serialization.load_pem_private_key(account_key_pem, password=None)
    assert isinstance(account_key, ec.EllipticCurvePrivateKey)
    account_pub = account_key.public_key()
    order_attempts = 0
    seen_nonces: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal order_attempts
        if request.method == "GET":
            return httpx.Response(200, json=_directory_payload())
        if request.method == "HEAD":
            nonce = "fresh-from-head" if order_attempts else "stale-nonce"
            return httpx.Response(204, headers={"Replay-Nonce": nonce})

        order_attempts += 1
        expected_nonce = "stale-nonce" if order_attempts == 1 else "fresh-from-head"
        protected, _, _ = _verify_jws_request(
            request,
            account_pub,
            expected_url=NEW_ORDER_URL,
            expected_nonce=expected_nonce,
            expect_jwk=False,
            expected_kid=ACCOUNT_URL,
        )
        seen_nonces.append(protected["nonce"])
        if order_attempts == 1:
            # Omit Replay-Nonce here to also exercise HEAD newNonce refetch on retry.
            return httpx.Response(
                400,
                headers={"Content-Type": "application/problem+json"},
                json={
                    "type": "urn:ietf:params:acme:error:badNonce",
                    "detail": "JWS has invalid anti-replay nonce",
                },
            )
        return httpx.Response(
            201,
            headers={"Location": ORDER_URL, "Replay-Nonce": "after-ok"},
            json={
                "status": "pending",
                "identifiers": [{"type": "dns", "value": "example.com"}],
                "authorizations": [AUTHZ_APEX_URL],
                "finalize": FINALIZE_URL,
            },
        )

    async with Rfc8555Client(
        DIRECTORY_URL,
        account_key_pem,
        account_url=ACCOUNT_URL,
        max_bad_nonce_retries=2,
        transport=httpx.MockTransport(handler),
    ) as client:
        order = await client.create_order(["example.com"])

    assert order.order_url == ORDER_URL
    assert seen_nonces == ["stale-nonce", "fresh-from-head"]


async def test_bad_nonce_exhaustion_raises() -> None:
    account_key_pem = generate_account_key_pem()
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        if request.method == "GET":
            return httpx.Response(200, json=_directory_payload())
        if request.method == "HEAD":
            return httpx.Response(204, headers={"Replay-Nonce": "n0"})
        attempts += 1
        return httpx.Response(
            400,
            headers={
                "Content-Type": "application/problem+json",
                "Replay-Nonce": f"n{attempts}",
            },
            json={
                "type": "urn:ietf:params:acme:error:badNonce",
                "detail": "still bad",
            },
        )

    async with Rfc8555Client(
        DIRECTORY_URL,
        account_key_pem,
        account_url=ACCOUNT_URL,
        max_bad_nonce_retries=2,
        transport=httpx.MockTransport(handler),
    ) as client:
        with pytest.raises(AcmeBadNonceError) as exc_info:
            await client.create_order(["example.com"])

    assert attempts == 3
    assert exc_info.value.status_code == 400
    assert exc_info.value.error_type == "urn:ietf:params:acme:error:badNonce"


@pytest.mark.parametrize(
    ("retry_header", "expected_min", "expected_max"),
    [
        ("120", 120.0, 120.0),
        (
            format_datetime(
                datetime.now(timezone.utc) + timedelta(seconds=60), usegmt=True
            ),
            55.0,
            61.0,
        ),
    ],
)
async def test_rate_limited_parses_retry_after(
    retry_header: str, expected_min: float, expected_max: float
) -> None:
    account_key_pem = generate_account_key_pem()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=_directory_payload())
        if request.method == "HEAD":
            return httpx.Response(204, headers={"Replay-Nonce": "n1"})
        return httpx.Response(
            429,
            headers={
                "Content-Type": "application/problem+json",
                "Retry-After": retry_header,
            },
            json={
                "type": "urn:ietf:params:acme:error:rateLimited",
                "detail": "too many orders",
            },
        )

    async with Rfc8555Client(
        DIRECTORY_URL,
        account_key_pem,
        account_url=ACCOUNT_URL,
        transport=httpx.MockTransport(handler),
    ) as client:
        with pytest.raises(AcmeRateLimitError) as exc_info:
            await client.create_order(["example.com"])

    err = exc_info.value
    assert err.status_code == 429
    assert err.error_type == "urn:ietf:params:acme:error:rateLimited"
    assert err.retry_after_seconds is not None
    assert expected_min <= err.retry_after_seconds <= expected_max


async def test_unauthorized_and_order_not_ready_error_mapping() -> None:
    account_key_pem = generate_account_key_pem()
    mode = "unauthorized"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=_directory_payload())
        if request.method == "HEAD":
            return httpx.Response(204, headers={"Replay-Nonce": "n1"})
        if mode == "unauthorized":
            return httpx.Response(
                403,
                headers={"Content-Type": "application/problem+json"},
                json={
                    "type": "urn:ietf:params:acme:error:unauthorized",
                    "detail": "account deactivated",
                },
            )
        return httpx.Response(
            403,
            headers={"Content-Type": "application/problem+json"},
            json={
                "type": "urn:ietf:params:acme:error:orderNotReady",
                "detail": "order status is pending",
            },
        )

    async with Rfc8555Client(
        DIRECTORY_URL,
        account_key_pem,
        account_url=ACCOUNT_URL,
        transport=httpx.MockTransport(handler),
    ) as client:
        with pytest.raises(AcmeUnauthorizedError) as unauth_exc:
            await client.create_order(["example.com"])
        assert unauth_exc.value.status_code == 403
        assert unauth_exc.value.detail == "account deactivated"

        mode = "orderNotReady"
        with pytest.raises(AcmeError) as not_ready_exc:
            await client.create_order(["example.com"])
        assert type(not_ready_exc.value) is AcmeError
        assert (
            not_ready_exc.value.error_type
            == "urn:ietf:params:acme:error:orderNotReady"
        )


async def test_config_and_protocol_validation_and_safe_repr() -> None:
    ec_pem = generate_account_key_pem()
    rsa_pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    p384_pem = ec.generate_private_key(ec.SECP384R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    with pytest.raises(AcmeConfigError):
        Rfc8555Client("", ec_pem)
    with pytest.raises(AcmeConfigError):
        Rfc8555Client("ftp://acme.example/directory", ec_pem)
    with pytest.raises(AcmeConfigError):
        Rfc8555Client(DIRECTORY_URL, rsa_pem)
    with pytest.raises(AcmeConfigError):
        Rfc8555Client(DIRECTORY_URL, p384_pem)
    with pytest.raises(AcmeConfigError):
        Rfc8555Client(DIRECTORY_URL, ec_pem, timeout=-1.0)
    with pytest.raises(AcmeConfigError):
        Rfc8555Client(DIRECTORY_URL, ec_pem, max_bad_nonce_retries=-1)

    async with httpx.AsyncClient() as owned_http:
        with pytest.raises(AcmeConfigError):
            Rfc8555Client(
                DIRECTORY_URL,
                ec_pem,
                http_client=owned_http,
                transport=httpx.MockTransport(lambda _: httpx.Response(200)),
            )
        with pytest.raises(AcmeConfigError):
            Rfc8555Client(
                DIRECTORY_URL,
                ec_pem,
                http_client=owned_http,
                ssl_context=ssl.create_default_context(),
            )

    def handler_missing_dns(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=_directory_payload(include_revoke=False))
        if request.method == "HEAD":
            return httpx.Response(204, headers={"Replay-Nonce": "n1"})
        return httpx.Response(
            200,
            headers={"Replay-Nonce": "n2"},
            json={
                "status": "pending",
                "identifier": {"type": "dns", "value": "example.com"},
                "challenges": [
                    {"type": "http-01", "url": "https://acme.example/h1", "token": "t", "status": "pending"}
                ],
            },
        )

    async with Rfc8555Client(
        DIRECTORY_URL,
        ec_pem,
        account_url=ACCOUNT_URL,
        transport=httpx.MockTransport(handler_missing_dns),
    ) as client:
        rendered = repr(client)
        assert "PRIVATE KEY" not in rendered
        assert ec_pem.decode("ascii").splitlines()[1] not in rendered
        assert DIRECTORY_URL in rendered

        order = AcmeOrder(
            order_url=ORDER_URL,
            status="pending",
            identifiers=("example.com",),
            authorizations=(AUTHZ_APEX_URL,),
            finalize_url=FINALIZE_URL,
        )
        with pytest.raises(AcmeProtocolError):
            await client.get_challenges(order)

        with pytest.raises(AcmeConfigError):
            await client.finalize_order(order, b"not-a-csr")

        cert_pem, _ = _make_self_signed_cert("example.com")
        with pytest.raises(AcmeProtocolError):
            await client.revoke_certificate(cert_pem)


async def test_transport_error_and_client_ownership() -> None:
    ec_pem = generate_account_key_pem()

    def failing_handler(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("network down")

    external_client = httpx.AsyncClient(
        transport=httpx.MockTransport(failing_handler)
    )
    try:
        async with Rfc8555Client(
            DIRECTORY_URL, ec_pem, http_client=external_client
        ) as client:
            with pytest.raises(AcmeTransportError):
                await client.get_directory()
        assert not external_client.is_closed
    finally:
        await external_client.aclose()

    internal_client = Rfc8555Client(
        DIRECTORY_URL, ec_pem, transport=httpx.MockTransport(failing_handler)
    )
    await internal_client.aclose()
    assert internal_client._client.is_closed


async def test_already_replaced_and_conflict_error_mapping_and_subproblems() -> None:
    account_key_pem = generate_account_key_pem()
    response_spec: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=_directory_payload())
        if request.method == "HEAD":
            return httpx.Response(204, headers={"Replay-Nonce": "n1"})
        return httpx.Response(
            response_spec["status"],
            headers=response_spec.get(
                "headers", {"Content-Type": "application/problem+json"}
            ),
            json=response_spec["json"],
        )

    async with Rfc8555Client(
        DIRECTORY_URL,
        account_key_pem,
        account_url=ACCOUNT_URL,
        transport=httpx.MockTransport(handler),
    ) as client:
        response_spec = {
            "status": 409,
            "headers": {
                "Content-Type": "application/problem+json",
                "Retry-After": "15",
            },
            "json": {
                "type": "urn:ietf:params:acme:error:alreadyReplaced",
                "detail": "certificate already has a replacement order",
                "subproblems": [
                    {
                        "type": "urn:ietf:params:acme:error:alreadyReplaced",
                        "detail": "replaced by another order",
                        "identifier": {"type": "dns", "value": "example.com"},
                    },
                    {
                        "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                        "detail": "bad host",
                        "identifier": "bad.example.com",
                    },
                    {
                        "type": 123,
                        "detail": None,
                        "identifier": {"type": "dns", "value": ""},
                    },
                    "not-a-dict",
                    42,
                ],
            },
        }
        with pytest.raises(AcmeAlreadyReplacedError) as replaced_exc:
            await client.create_order(
                ["example.com"], replaces_cert_id="cert-id-1"
            )
        err = replaced_exc.value
        assert err.status_code == 409
        assert err.error_type == "urn:ietf:params:acme:error:alreadyReplaced"
        assert err.detail == "certificate already has a replacement order"
        assert err.retry_after_seconds == 15.0
        assert err.subproblems == (
            AcmeSubproblem(
                error_type="urn:ietf:params:acme:error:alreadyReplaced",
                detail="replaced by another order",
                identifier="example.com",
            ),
            AcmeSubproblem(
                error_type="urn:ietf:params:acme:error:rejectedIdentifier",
                detail="bad host",
                identifier="bad.example.com",
            ),
            AcmeSubproblem(error_type=None, detail=None, identifier=None),
        )

        response_spec = {
            "status": 409,
            "json": {
                "type": "urn:ietf:params:acme:error:conflict",
                "detail": "Replaces field conflicts with an existing replacement order",
            },
        }
        with pytest.raises(AcmeAlreadyReplacedError) as legacy_exc:
            await client.create_order(
                ["example.com"], replaces_cert_id="cert-id-1"
            )
        assert legacy_exc.value.status_code == 409
        assert legacy_exc.value.error_type == "urn:ietf:params:acme:error:conflict"
        assert legacy_exc.value.subproblems == ()

        response_spec = {
            "status": 409,
            "json": {
                "type": "urn:ietf:params:acme:error:conflict",
                "detail": "concurrent modification of account state",
                "subproblems": "malformed-not-a-list",
            },
        }
        with pytest.raises(AcmeError) as plain_exc:
            await client.create_order(["example.com"])
        assert type(plain_exc.value) is AcmeError
        assert plain_exc.value.status_code == 409
        assert plain_exc.value.subproblems == ()

        response_spec = {
            "status": 403,
            "json": {
                "type": "urn:ietf:params:acme:error:unauthorized",
                "detail": "account deactivated",
                "subproblems": [
                    {
                        "type": "urn:ietf:params:acme:error:unauthorized",
                        "detail": "domain blocked",
                        "identifier": {"type": "dns", "value": "blocked.example.com"},
                    }
                ],
            },
        }
        with pytest.raises(AcmeUnauthorizedError) as unauth_exc:
            await client.create_order(["blocked.example.com"])
        assert unauth_exc.value.subproblems == (
            AcmeSubproblem(
                error_type="urn:ietf:params:acme:error:unauthorized",
                detail="domain blocked",
                identifier="blocked.example.com",
            ),
        )
