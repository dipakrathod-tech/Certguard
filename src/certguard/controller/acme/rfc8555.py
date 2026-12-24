from __future__ import annotations

import base64
import hashlib
import json
import math
import ssl
from collections import deque
from collections.abc import Sequence
from typing import Any, Self, cast
from urllib.parse import urlsplit

import httpx
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from certguard.controller.acme.provider import (
    AcmeAccount,
    AcmeAlreadyReplacedError,
    AcmeAuthorizationStatus,
    AcmeBadNonceError,
    AcmeChallenge,
    AcmeChallengeResponse,
    AcmeChallengeStatus,
    AcmeConfigError,
    AcmeDirectory,
    AcmeError,
    AcmeOrder,
    AcmeOrderStatus,
    AcmeProtocolError,
    AcmeRateLimitError,
    AcmeSubproblem,
    AcmeTransportError,
    AcmeUnauthorizedError,
    parse_retry_after,
    parse_rfc3339_utc,
)

_ORDER_STATUSES = frozenset({"pending", "ready", "processing", "valid", "invalid"})
_AUTHZ_STATUSES = frozenset(
    {"pending", "valid", "invalid", "deactivated", "expired", "revoked"}
)
_CHALLENGE_STATUSES = frozenset({"pending", "processing", "valid", "invalid"})

_ERR_BAD_NONCE = "urn:ietf:params:acme:error:badNonce"
_ERR_RATE_LIMITED = "urn:ietf:params:acme:error:rateLimited"
_ERR_UNAUTHORIZED = "urn:ietf:params:acme:error:unauthorized"
_ERR_ALREADY_REPLACED = "urn:ietf:params:acme:error:alreadyReplaced"
_ERR_CONFLICT = "urn:ietf:params:acme:error:conflict"

_P256_COORD_SIZE = 32
_MAX_NONCE_POOL = 64
_MAX_CRL_REASON = 10


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _validate_http_url(value: object, label: str, error_cls: type[AcmeError]) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise error_cls(f"{label} must be a non-empty HTTP(S) URL")
    if any(ch.isspace() for ch in value):
        raise error_cls(f"{label} must not contain whitespace")
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise error_cls(f"{label} must be an http:// or https:// URL")
    return value


def _load_p256_key(account_key_pem: bytes) -> ec.EllipticCurvePrivateKey:
    if not isinstance(account_key_pem, bytes) or not account_key_pem:
        raise AcmeConfigError("account_key_pem must be non-empty bytes")
    try:
        key = serialization.load_pem_private_key(account_key_pem, password=None)
    except (TypeError, ValueError, UnsupportedAlgorithm):
        raise AcmeConfigError(
            "account_key_pem must be an unencrypted valid PEM private key"
        ) from None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise AcmeConfigError("account_key_pem must be an ECDSA P-256 (secp256r1) key")
    return key


def _build_jwk_and_thumbprint(
    private_key: ec.EllipticCurvePrivateKey,
) -> tuple[dict[str, str], str]:
    numbers = private_key.public_key().public_numbers()
    jwk = {
        "crv": "P-256",
        "kty": "EC",
        "x": _b64url(numbers.x.to_bytes(_P256_COORD_SIZE, "big")),
        "y": _b64url(numbers.y.to_bytes(_P256_COORD_SIZE, "big")),
    }
    canonical = json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return jwk, _b64url(hashlib.sha256(canonical).digest())


def _pem_to_bytes(pem: bytes | str, label: str) -> bytes:
    if isinstance(pem, bytes):
        if not pem:
            raise AcmeConfigError(f"{label} must be non-empty")
        return pem
    if isinstance(pem, str):
        if not pem or not pem.isascii():
            raise AcmeConfigError(f"{label} must be non-empty ASCII PEM text")
        return pem.encode("ascii")
    raise AcmeConfigError(f"{label} must be bytes or str")


def _parse_json_object(response: httpx.Response, context: str) -> dict[str, Any]:
    try:
        data = response.json()
    except ValueError:
        raise AcmeProtocolError(f"{context} response is not valid JSON") from None
    if not isinstance(data, dict):
        raise AcmeProtocolError(f"{context} response must be a JSON object")
    return data


def _require_str(data: dict[str, Any], field: str, context: str) -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value:
        raise AcmeProtocolError(f"{context} missing required string field {field!r}")
    return value


def _format_problem_detail(raw_error: Any) -> str | None:
    if raw_error is None:
        return None
    if isinstance(raw_error, str):
        return raw_error or None
    if isinstance(raw_error, dict):
        detail = raw_error.get("detail")
        if isinstance(detail, str) and detail:
            return detail
        error_type = raw_error.get("type")
        if isinstance(error_type, str) and error_type:
            return error_type
        return json.dumps(raw_error, sort_keys=True)
    return str(raw_error)


def _parse_subproblems(raw: Any) -> tuple[AcmeSubproblem, ...]:
    if not isinstance(raw, list):
        return ()
    parsed: list[AcmeSubproblem] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        raw_type = item.get("type")
        sub_type = raw_type if isinstance(raw_type, str) else None
        raw_detail = item.get("detail")
        sub_detail = raw_detail if isinstance(raw_detail, str) else None
        raw_identifier = item.get("identifier")
        identifier: str | None = None
        if isinstance(raw_identifier, dict):
            ident_value = raw_identifier.get("value")
            if isinstance(ident_value, str) and ident_value:
                identifier = ident_value
        elif isinstance(raw_identifier, str) and raw_identifier:
            identifier = raw_identifier
        parsed.append(
            AcmeSubproblem(
                error_type=sub_type,
                detail=sub_detail,
                identifier=identifier,
            )
        )
    return tuple(parsed)


def _is_legacy_conflict_replacement(
    status: int, error_type: str | None, detail: str | None
) -> bool:
    if status != 409 or error_type != _ERR_CONFLICT or detail is None:
        return False
    lowered = detail.lower()
    return "replaces" in lowered or "replacement" in lowered


def _parse_error_response(response: httpx.Response) -> AcmeError:
    status = response.status_code
    retry_after = parse_retry_after(response.headers.get("Retry-After"))
    error_type: str | None = None
    detail: str | None = None
    subproblems: tuple[AcmeSubproblem, ...] = ()

    content_type = response.headers.get("Content-Type", "").lower()
    if "json" in content_type:
        try:
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            if isinstance(body.get("type"), str):
                error_type = body["type"]
            if isinstance(body.get("detail"), str):
                detail = body["detail"]
            subproblems = _parse_subproblems(body.get("subproblems"))

    message = detail or error_type or f"ACME request failed with HTTP {status}"
    error_cls: type[AcmeError] = AcmeError
    if error_type == _ERR_BAD_NONCE:
        error_cls = AcmeBadNonceError
    elif error_type == _ERR_RATE_LIMITED or status == 429:
        error_cls = AcmeRateLimitError
    elif error_type == _ERR_UNAUTHORIZED:
        error_cls = AcmeUnauthorizedError
    elif error_type == _ERR_ALREADY_REPLACED or _is_legacy_conflict_replacement(
        status, error_type, detail
    ):
        error_cls = AcmeAlreadyReplacedError

    return error_cls(
        message,
        status_code=status,
        error_type=error_type,
        detail=detail,
        retry_after_seconds=retry_after,
        subproblems=subproblems,
    )


def _parse_order(
    response: httpx.Response,
    *,
    fallback_order_url: str | None,
    default_replaces_cert_id: str | None = None,
) -> AcmeOrder:
    raw_location = response.headers.get("Location") or fallback_order_url
    order_url = _validate_http_url(raw_location, "order Location", AcmeProtocolError)
    data = _parse_json_object(response, "order")

    status = _require_str(data, "status", "order")
    if status not in _ORDER_STATUSES:
        raise AcmeProtocolError(f"order has unsupported status {status!r}")

    raw_identifiers = data.get("identifiers")
    if not isinstance(raw_identifiers, list):
        raise AcmeProtocolError("order missing required list field 'identifiers'")
    identifiers: list[str] = []
    for item in raw_identifiers:
        if not isinstance(item, dict):
            raise AcmeProtocolError("order identifier entry must be an object")
        identifiers.append(_require_str(item, "value", "order identifier"))

    raw_authzs = data.get("authorizations")
    if not isinstance(raw_authzs, list):
        raise AcmeProtocolError("order missing required list field 'authorizations'")
    authorizations = tuple(
        _validate_http_url(url, "authorization URL", AcmeProtocolError)
        for url in raw_authzs
    )

    finalize_url = _validate_http_url(
        data.get("finalize"), "order finalize URL", AcmeProtocolError
    )
    raw_cert_url = data.get("certificate")
    certificate_url = (
        None
        if raw_cert_url is None
        else _validate_http_url(raw_cert_url, "order certificate URL", AcmeProtocolError)
    )
    expires_at = parse_rfc3339_utc(data.get("expires"))
    raw_replaces = data.get("replaces")
    replaces_cert_id = (
        raw_replaces if isinstance(raw_replaces, str) else default_replaces_cert_id
    )

    return AcmeOrder(
        order_url=order_url,
        status=cast(AcmeOrderStatus, status),
        identifiers=tuple(identifiers),
        authorizations=authorizations,
        finalize_url=finalize_url,
        certificate_url=certificate_url,
        expires_at=expires_at,
        replaces_cert_id=replaces_cert_id,
        retry_after_seconds=parse_retry_after(response.headers.get("Retry-After")),
        error=_format_problem_detail(data.get("error")),
    )


class Rfc8555Client:
    """Thin async RFC 8555 ACME client using ES256 JWS over httpx."""

    def __init__(
        self,
        directory_url: str,
        account_key_pem: bytes,
        *,
        account_url: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        timeout: float = 30.0,
        max_bad_nonce_retries: int = 2,
        http_client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        user_agent: str = "Certguard/0.1.0",
    ) -> None:
        self._directory_url = _validate_http_url(
            directory_url, "directory_url", AcmeConfigError
        )
        self._private_key = _load_p256_key(account_key_pem)
        self._jwk, self._thumbprint = _build_jwk_and_thumbprint(self._private_key)
        self._account_url = (
            None
            if account_url is None
            else _validate_http_url(account_url, "account_url", AcmeConfigError)
        )

        if ssl_context is not None and not isinstance(ssl_context, ssl.SSLContext):
            raise AcmeConfigError("ssl_context must be an ssl.SSLContext or None")
        if (
            not isinstance(timeout, (int, float))
            or isinstance(timeout, bool)
            or not math.isfinite(timeout)
            or timeout < 0
        ):
            raise AcmeConfigError("timeout must be a finite non-negative number")
        if (
            not isinstance(max_bad_nonce_retries, int)
            or isinstance(max_bad_nonce_retries, bool)
            or max_bad_nonce_retries < 0
        ):
            raise AcmeConfigError(
                "max_bad_nonce_retries must be a non-negative integer"
            )
        if not isinstance(user_agent, str) or not user_agent.strip():
            raise AcmeConfigError("user_agent must be a non-empty string")
        if http_client is not None and (ssl_context is not None or transport is not None):
            raise AcmeConfigError(
                "http_client cannot be combined with ssl_context or transport"
            )

        self._max_bad_nonce_retries = max_bad_nonce_retries
        self._directory: AcmeDirectory | None = None
        self._nonces: deque[str] = deque(maxlen=_MAX_NONCE_POOL)

        if http_client is not None:
            self._client = http_client
            self._owns_client = False
        else:
            verify: ssl.SSLContext | bool = (
                ssl_context if ssl_context is not None else True
            )
            self._client = httpx.AsyncClient(
                verify=verify,
                timeout=timeout,
                transport=transport,
                headers={"User-Agent": user_agent},
            )
            self._owns_client = True

    @property
    def account_url(self) -> str | None:
        return self._account_url

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _record_nonce(self, response: httpx.Response) -> None:
        nonce = response.headers.get("Replay-Nonce")
        if nonce is not None:
            stripped = nonce.strip()
            if stripped:
                self._nonces.append(stripped)

    async def get_directory(self) -> AcmeDirectory:
        if self._directory is not None:
            return self._directory
        try:
            response = await self._client.get(self._directory_url)
        except httpx.HTTPError as exc:
            raise AcmeTransportError(f"directory fetch failed: {exc}") from exc

        self._record_nonce(response)
        if response.status_code >= 400:
            raise _parse_error_response(response)

        data = _parse_json_object(response, "directory")
        new_nonce = _validate_http_url(
            data.get("newNonce"), "directory newNonce", AcmeProtocolError
        )
        new_account = _validate_http_url(
            data.get("newAccount"), "directory newAccount", AcmeProtocolError
        )
        new_order = _validate_http_url(
            data.get("newOrder"), "directory newOrder", AcmeProtocolError
        )
        raw_revoke = data.get("revokeCert")
        revoke_cert = (
            None
            if raw_revoke is None
            else _validate_http_url(
                raw_revoke, "directory revokeCert", AcmeProtocolError
            )
        )
        raw_renewal_info = data.get("renewalInfo")
        renewal_info = (
            None
            if raw_renewal_info is None
            else _validate_http_url(
                raw_renewal_info, "directory renewalInfo", AcmeProtocolError
            )
        )
        meta = data.get("meta")
        external_account_required = (
            bool(meta.get("externalAccountRequired", False))
            if isinstance(meta, dict)
            else False
        )

        self._directory = AcmeDirectory(
            new_nonce=new_nonce,
            new_account=new_account,
            new_order=new_order,
            revoke_cert=revoke_cert,
            renewal_info=renewal_info,
            external_account_required=external_account_required,
        )
        return self._directory

    async def _get_nonce(self) -> str:
        if self._nonces:
            return self._nonces.pop()

        directory = await self.get_directory()
        try:
            response = await self._client.head(directory.new_nonce)
        except httpx.HTTPError as exc:
            raise AcmeTransportError(f"newNonce request failed: {exc}") from exc

        self._record_nonce(response)
        if response.status_code >= 400:
            raise _parse_error_response(response)
        if not self._nonces:
            raise AcmeProtocolError("newNonce response missing Replay-Nonce header")
        return self._nonces.pop()

    def _sign_jws(
        self,
        url: str,
        payload: dict[str, Any] | None,
        *,
        nonce: str,
        use_jwk: bool,
    ) -> bytes:
        protected: dict[str, Any] = {"alg": "ES256", "nonce": nonce, "url": url}
        if use_jwk:
            protected["jwk"] = self._jwk
        else:
            if self._account_url is None:
                raise AcmeConfigError(
                    "account_url must be set before sending authenticated ACME requests"
                )
            protected["kid"] = self._account_url

        protected_b64 = _b64url(
            json.dumps(protected, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        if payload is None:
            payload_b64 = ""
        else:
            payload_b64 = _b64url(
                json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
                    "utf-8"
                )
            )

        signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")
        der_sig = self._private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der_sig)
        raw_sig = r.to_bytes(_P256_COORD_SIZE, "big") + s.to_bytes(
            _P256_COORD_SIZE, "big"
        )
        return json.dumps(
            {
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": _b64url(raw_sig),
            },
            separators=(",", ":"),
        ).encode("utf-8")

    async def _post_jws(
        self,
        url: str,
        payload: dict[str, Any] | None,
        *,
        use_jwk: bool = False,
        accept: str | None = None,
    ) -> httpx.Response:
        headers = {"Content-Type": "application/jose+json"}
        if accept is not None:
            headers["Accept"] = accept

        for attempt in range(self._max_bad_nonce_retries + 1):
            nonce = await self._get_nonce()
            body = self._sign_jws(url, payload, nonce=nonce, use_jwk=use_jwk)
            try:
                response = await self._client.post(url, content=body, headers=headers)
            except httpx.HTTPError as exc:
                raise AcmeTransportError(f"ACME POST {url} failed: {exc}") from exc

            self._record_nonce(response)
            if response.status_code < 400:
                return response

            error = _parse_error_response(response)
            if (
                isinstance(error, AcmeBadNonceError)
                and attempt < self._max_bad_nonce_retries
            ):
                continue
            raise error

        raise AssertionError("unreachable")

    async def create_account(
        self, contact_emails: Sequence[str], *, terms_of_service_agreed: bool = True
    ) -> AcmeAccount:
        if isinstance(contact_emails, (str, bytes)):
            raise AcmeConfigError("contact_emails must be a sequence of email strings")
        contacts: list[str] = []
        for email in contact_emails:
            if not isinstance(email, str) or not email.strip():
                raise AcmeConfigError("contact email entries must be non-empty strings")
            cleaned = email.strip()
            if cleaned.startswith("mailto:"):
                if not cleaned[7:].strip():
                    raise AcmeConfigError("contact email entries must not be empty")
                contacts.append(cleaned)
            else:
                contacts.append(f"mailto:{cleaned}")

        directory = await self.get_directory()
        payload: dict[str, Any] = {
            "termsOfServiceAgreed": bool(terms_of_service_agreed)
        }
        if contacts:
            payload["contact"] = contacts

        response = await self._post_jws(directory.new_account, payload, use_jwk=True)
        account_url = _validate_http_url(
            response.headers.get("Location"),
            "newAccount Location",
            AcmeProtocolError,
        )
        data = _parse_json_object(response, "newAccount")
        status = _require_str(data, "status", "newAccount")
        raw_contacts = data.get("contact")
        parsed_contacts = (
            tuple(item for item in raw_contacts if isinstance(item, str))
            if isinstance(raw_contacts, list)
            else tuple(contacts)
        )
        self._account_url = account_url
        return AcmeAccount(
            account_url=account_url, status=status, contacts=parsed_contacts
        )

    async def create_order(
        self, identifiers: Sequence[str], *, replaces_cert_id: str | None = None
    ) -> AcmeOrder:
        if isinstance(identifiers, (str, bytes)) or not identifiers:
            raise AcmeConfigError("identifiers must be a non-empty sequence of strings")
        normalized_identifiers: list[str] = []
        for ident in identifiers:
            if not isinstance(ident, str) or not ident.strip():
                raise AcmeConfigError("identifier entries must be non-empty strings")
            normalized_identifiers.append(ident.strip())

        if replaces_cert_id is not None and (
            not isinstance(replaces_cert_id, str) or not replaces_cert_id.strip()
        ):
            raise AcmeConfigError("replaces_cert_id must be a non-empty string or None")

        directory = await self.get_directory()
        payload: dict[str, Any] = {
            "identifiers": [
                {"type": "dns", "value": ident} for ident in normalized_identifiers
            ]
        }
        if replaces_cert_id is not None:
            payload["replaces"] = replaces_cert_id

        response = await self._post_jws(directory.new_order, payload)
        return _parse_order(
            response,
            fallback_order_url=None,
            default_replaces_cert_id=replaces_cert_id,
        )

    async def get_challenges(self, order: AcmeOrder) -> tuple[AcmeChallenge, ...]:
        challenges: list[AcmeChallenge] = []
        for authz_url in order.authorizations:
            response = await self._post_jws(authz_url, None)
            retry_after = parse_retry_after(response.headers.get("Retry-After"))
            data = _parse_json_object(response, "authorization")

            authz_status = _require_str(data, "status", "authorization")
            if authz_status not in _AUTHZ_STATUSES:
                raise AcmeProtocolError(
                    f"authorization has unsupported status {authz_status!r}"
                )

            ident_obj = data.get("identifier")
            if not isinstance(ident_obj, dict):
                raise AcmeProtocolError(
                    "authorization missing required object field 'identifier'"
                )
            raw_value = _require_str(ident_obj, "value", "authorization identifier")
            wildcard_flag = data.get("wildcard", False)
            if not isinstance(wildcard_flag, bool):
                raise AcmeProtocolError("authorization 'wildcard' must be a boolean")

            authz_ident = raw_value.removeprefix("*.")
            wildcard = wildcard_flag or raw_value.startswith("*.")
            identifier = f"*.{authz_ident}" if wildcard else authz_ident

            raw_challenges = data.get("challenges")
            if not isinstance(raw_challenges, list):
                raise AcmeProtocolError(
                    "authorization missing required list field 'challenges'"
                )
            dns_challenge = next(
                (
                    entry
                    for entry in raw_challenges
                    if isinstance(entry, dict) and entry.get("type") == "dns-01"
                ),
                None,
            )
            if dns_challenge is None:
                raise AcmeProtocolError(
                    f"authorization {authz_url} does not offer a dns-01 challenge"
                )

            challenge_url = _validate_http_url(
                dns_challenge.get("url"), "challenge url", AcmeProtocolError
            )
            token = _require_str(dns_challenge, "token", "challenge")
            if not token.isascii():
                raise AcmeProtocolError("challenge token must be ASCII")
            ch_status = _require_str(dns_challenge, "status", "challenge")
            if ch_status not in _CHALLENGE_STATUSES:
                raise AcmeProtocolError(
                    f"challenge has unsupported status {ch_status!r}"
                )

            digest = hashlib.sha256(
                f"{token}.{self._thumbprint}".encode("ascii")
            ).digest()
            challenges.append(
                AcmeChallenge(
                    identifier=identifier,
                    wildcard=wildcard,
                    authorization_url=authz_url,
                    authorization_status=cast(AcmeAuthorizationStatus, authz_status),
                    challenge_url=challenge_url,
                    challenge_type="dns-01",
                    token=token,
                    dns_record_name=f"_acme-challenge.{authz_ident}",
                    dns_record_value=_b64url(digest),
                    status=cast(AcmeChallengeStatus, ch_status),
                    retry_after_seconds=retry_after,
                    error=_format_problem_detail(dns_challenge.get("error"))
                    or _format_problem_detail(data.get("error")),
                )
            )
        return tuple(challenges)

    async def submit_challenge_ready(
        self, challenge: AcmeChallenge
    ) -> AcmeChallengeResponse:
        challenge_url = _validate_http_url(
            challenge.challenge_url, "challenge_url", AcmeConfigError
        )
        response = await self._post_jws(challenge_url, {})
        data = _parse_json_object(response, "challenge")
        status = _require_str(data, "status", "challenge")
        if status not in _CHALLENGE_STATUSES:
            raise AcmeProtocolError(f"challenge has unsupported status {status!r}")
        raw_url = data.get("url")
        returned_url = (
            _validate_http_url(raw_url, "challenge url", AcmeProtocolError)
            if raw_url is not None
            else challenge_url
        )
        return AcmeChallengeResponse(
            challenge_url=returned_url,
            status=cast(AcmeChallengeStatus, status),
            retry_after_seconds=parse_retry_after(response.headers.get("Retry-After")),
            error=_format_problem_detail(data.get("error")),
        )

    async def poll_order(self, order_url: str) -> AcmeOrder:
        validated_url = _validate_http_url(order_url, "order_url", AcmeConfigError)
        response = await self._post_jws(validated_url, None)
        return _parse_order(response, fallback_order_url=validated_url)

    async def finalize_order(
        self, order: AcmeOrder, csr_pem: bytes | str
    ) -> AcmeOrder:
        raw_csr = _pem_to_bytes(csr_pem, "csr_pem")
        try:
            csr = x509.load_pem_x509_csr(raw_csr)
        except (TypeError, ValueError, UnsupportedAlgorithm):
            raise AcmeConfigError("malformed CSR PEM") from None
        try:
            signature_valid = csr.is_signature_valid
        except (ValueError, UnsupportedAlgorithm):
            signature_valid = False
        if not signature_valid:
            raise AcmeConfigError("CSR signature is invalid")

        csr_der = csr.public_bytes(serialization.Encoding.DER)
        response = await self._post_jws(order.finalize_url, {"csr": _b64url(csr_der)})
        return _parse_order(
            response,
            fallback_order_url=order.order_url,
            default_replaces_cert_id=order.replaces_cert_id,
        )

    async def download_certificate(self, certificate_url: str) -> str:
        validated_url = _validate_http_url(
            certificate_url, "certificate_url", AcmeConfigError
        )
        response = await self._post_jws(
            validated_url, None, accept="application/pem-certificate-chain"
        )
        try:
            pem_text = response.content.decode("utf-8")
        except UnicodeDecodeError:
            raise AcmeProtocolError(
                "certificate response is not valid UTF-8"
            ) from None
        if "-----BEGIN CERTIFICATE-----" not in pem_text:
            raise AcmeProtocolError("certificate response does not contain PEM data")
        return pem_text if pem_text.endswith("\n") else f"{pem_text}\n"

    async def revoke_certificate(
        self, cert_pem: bytes | str, *, reason: int = 0
    ) -> None:
        if (
            not isinstance(reason, int)
            or isinstance(reason, bool)
            or not (0 <= reason <= _MAX_CRL_REASON)
        ):
            raise AcmeConfigError(
                f"reason must be an integer between 0 and {_MAX_CRL_REASON}"
            )
        raw_cert = _pem_to_bytes(cert_pem, "cert_pem")
        try:
            cert = x509.load_pem_x509_certificate(raw_cert)
        except (TypeError, ValueError, UnsupportedAlgorithm):
            raise AcmeConfigError("malformed certificate PEM") from None

        directory = await self.get_directory()
        if directory.revoke_cert is None:
            raise AcmeProtocolError("ACME directory does not advertise revokeCert")

        cert_der = cert.public_bytes(serialization.Encoding.DER)
        await self._post_jws(
            directory.revoke_cert,
            {"certificate": _b64url(cert_der), "reason": reason},
        )

    def __repr__(self) -> str:
        return (
            f"Rfc8555Client(directory_url={self._directory_url!r}, "
            f"account_url={self._account_url!r})"
        )


__all__ = ["Rfc8555Client"]
