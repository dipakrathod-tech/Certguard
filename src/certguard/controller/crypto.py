"""Controller cryptography: SecretBox AEAD envelopes and AgentCA mTLS PKI."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Self

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

MASTER_KEY_ENV = "CERTGUARD_MASTER_KEY"
MASTER_KEY_ID_ENV = "CERTGUARD_MASTER_KEY_ID"
DEFAULT_KEY_ID = "k1"

_KEY_SIZE = 32
_NONCE_SIZE = 12
_TAG_SIZE = 16
_MIN_PAYLOAD_SIZE = _NONCE_SIZE + _TAG_SIZE

_KEY_ID_RE = re.compile(r"[A-Za-z0-9._-]+")
_STRICT_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+={0,2}")


class CryptoError(Exception):
    """Base error for controller cryptography failures."""


class SecretBoxError(CryptoError):
    """Base error for SecretBox configuration and envelope operations."""


class SecretBoxConfigError(SecretBoxError):
    """Raised when SecretBox keys, key IDs, or environment settings are invalid."""


class UnknownKeyIdError(SecretBoxError):
    """Raised when decrypting a well-formed envelope whose key_id is not loaded."""


class DecryptionError(SecretBoxError):
    """Raised when an envelope is malformed, tampered with, or fails authentication."""


def _is_valid_key_id(key_id: object) -> bool:
    return isinstance(key_id, str) and _KEY_ID_RE.fullmatch(key_id) is not None


def _build_aad(key_id: str, context: bytes) -> bytes:
    if not isinstance(context, bytes):
        raise TypeError("context must be bytes")
    key_id_bytes = key_id.encode("ascii")
    return len(key_id_bytes).to_bytes(4, "big") + key_id_bytes + context


def _decode_strict_base64url(payload: str) -> bytes:
    if not payload or not payload.isascii() or len(payload) % 4 != 0:
        raise DecryptionError("envelope payload is not valid base64url")
    if _STRICT_B64URL_RE.fullmatch(payload) is None:
        raise DecryptionError("envelope payload is not valid base64url")
    try:
        raw = base64.b64decode(payload.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise DecryptionError("envelope payload is not valid base64url") from None
    if base64.urlsafe_b64encode(raw).decode("ascii") != payload:
        raise DecryptionError("envelope payload is not canonical base64url")
    return raw


def _decode_env_key(raw_value: str) -> bytes:
    if not raw_value or not raw_value.isascii():
        raise SecretBoxConfigError(
            f"{MASTER_KEY_ENV} must be valid base64url encoding of {_KEY_SIZE} bytes"
        )
    if _STRICT_B64URL_RE.fullmatch(raw_value) is None:
        raise SecretBoxConfigError(
            f"{MASTER_KEY_ENV} must be valid base64url encoding of {_KEY_SIZE} bytes"
        )
    if "=" in raw_value:
        if len(raw_value) % 4 != 0:
            raise SecretBoxConfigError(f"{MASTER_KEY_ENV} has invalid base64url padding")
        padded = raw_value
    else:
        remainder = len(raw_value) % 4
        if remainder == 1:
            raise SecretBoxConfigError(
                f"{MASTER_KEY_ENV} must be valid base64url encoding of {_KEY_SIZE} bytes"
            )
        padded = raw_value + ("=" * ((4 - remainder) % 4))
    try:
        decoded = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise SecretBoxConfigError(
            f"{MASTER_KEY_ENV} must be valid base64url encoding of {_KEY_SIZE} bytes"
        ) from None
    if base64.urlsafe_b64encode(decoded).decode("ascii") != padded:
        raise SecretBoxConfigError(
            f"{MASTER_KEY_ENV} must be valid base64url encoding of {_KEY_SIZE} bytes"
        )
    if len(decoded) != _KEY_SIZE:
        raise SecretBoxConfigError(
            f"{MASTER_KEY_ENV} must decode to exactly {_KEY_SIZE} bytes"
        )
    return decoded


class SecretBox:
    """Encrypts and decrypts secrets in `<key_id>:<base64url(nonce + ciphertext)>` envelopes."""

    def __init__(self, keys: Mapping[str, bytes], active_key_id: str) -> None:
        if not isinstance(keys, Mapping) or not keys:
            raise SecretBoxConfigError("keys must be a non-empty mapping")

        ciphers: dict[str, AESGCM] = {}
        for key_id, key in keys.items():
            if not _is_valid_key_id(key_id):
                raise SecretBoxConfigError("each key_id must match ^[A-Za-z0-9._-]+$")
            if not isinstance(key, bytes) or len(key) != _KEY_SIZE:
                raise SecretBoxConfigError(
                    f"key {key_id!r} must be bytes of exact length {_KEY_SIZE}"
                )
            ciphers[key_id] = AESGCM(key)

        if not _is_valid_key_id(active_key_id) or active_key_id not in ciphers:
            raise SecretBoxConfigError("active_key_id must exist in keys")

        self._ciphers = ciphers
        self._active_key_id = active_key_id

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Self:
        source = os.environ if env is None else env
        raw_key = source.get(MASTER_KEY_ENV)
        if not isinstance(raw_key, str) or not raw_key:
            raise SecretBoxConfigError(f"{MASTER_KEY_ENV} is required")

        key_id = source.get(MASTER_KEY_ID_ENV, DEFAULT_KEY_ID)
        if not _is_valid_key_id(key_id):
            raise SecretBoxConfigError(
                f"{MASTER_KEY_ID_ENV} must match ^[A-Za-z0-9._-]+$"
            )

        key_bytes = _decode_env_key(raw_key)
        return cls({key_id: key_bytes}, active_key_id=key_id)

    @property
    def active_key_id(self) -> str:
        return self._active_key_id

    def encrypt(self, plaintext: bytes, *, context: bytes = b"") -> str:
        if not isinstance(plaintext, bytes):
            raise TypeError("plaintext must be bytes")
        aad = _build_aad(self._active_key_id, context)
        nonce = os.urandom(_NONCE_SIZE)
        ciphertext = self._ciphers[self._active_key_id].encrypt(nonce, plaintext, aad)
        encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
        return f"{self._active_key_id}:{encoded}"

    def decrypt(self, envelope: str, *, context: bytes = b"") -> bytes:
        if not isinstance(envelope, str):
            raise DecryptionError("envelope must be a string")
        parts = envelope.split(":")
        if len(parts) != 2:
            raise DecryptionError("envelope must have format '<key_id>:<payload>'")

        key_id, payload = parts
        if not _is_valid_key_id(key_id):
            raise DecryptionError("envelope has invalid key_id")

        raw = _decode_strict_base64url(payload)
        if len(raw) < _MIN_PAYLOAD_SIZE:
            raise DecryptionError("envelope payload is truncated")

        cipher = self._ciphers.get(key_id)
        if cipher is None:
            raise UnknownKeyIdError(f"unknown key_id: {key_id!r}")

        aad = _build_aad(key_id, context)
        nonce = raw[:_NONCE_SIZE]
        ciphertext = raw[_NONCE_SIZE:]
        try:
            return cipher.decrypt(nonce, ciphertext, aad)
        except InvalidTag:
            raise DecryptionError("envelope authentication failed") from None

    def __repr__(self) -> str:
        key_ids = tuple(sorted(self._ciphers))
        return f"SecretBox(active_key_id={self._active_key_id!r}, key_ids={key_ids!r})"


AGENT_URI_PREFIX = "urn:certguard:agent:"
_MIN_RSA_KEY_SIZE = 2048
_MAX_COMMON_NAME_LEN = 64

type _CAPrivateKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
type _SupportedPublicKey = ec.EllipticCurvePublicKey | rsa.RSAPublicKey


class AgentCAError(CryptoError):
    """Base error for AgentCA configuration, signing, and verification failures."""


class AgentCAConfigError(AgentCAError):
    """Raised when AgentCA keys, certificates, or parameters are invalid."""


class InvalidCsrError(AgentCAError):
    """Raised when an agent CSR or requested agent_id is invalid."""


class AgentCertVerificationError(AgentCAError):
    """Raised when an agent session certificate fails verification."""


class AgentCertRevokedError(AgentCertVerificationError):
    """Raised when an otherwise valid agent certificate is revoked."""


@dataclass(frozen=True, slots=True)
class IssuedAgentCert:
    """Signed agent mTLS client certificate and its derived metadata."""

    cert_pem: bytes
    cert_der: bytes
    fingerprint_sha256: str
    not_after: datetime
    serial_number: int
    agent_id: str


@dataclass(frozen=True, slots=True)
class VerifiedAgentSession:
    """Verified agent identity extracted from an mTLS client certificate."""

    agent_id: str
    fingerprint_sha256: str
    not_after: datetime
    serial_number: int


def cert_fingerprint_sha256(der_cert: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of a DER-encoded certificate."""
    if not isinstance(der_cert, bytes):
        raise TypeError("der_cert must be bytes")
    return hashlib.sha256(der_cert).hexdigest()


def _is_valid_agent_id(agent_id: object) -> bool:
    return (
        isinstance(agent_id, str)
        and _is_valid_key_id(agent_id)
        and agent_id not in {".", ".."}
        and len(agent_id) <= _MAX_COMMON_NAME_LEN
    )


def _normalize_utc(value: datetime | None, error_cls: type[AgentCAError]) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise error_cls("timestamp must be a timezone-aware datetime")
    return value.astimezone(timezone.utc)


def _validate_validity_days(validity_days: object) -> int:
    if (
        not isinstance(validity_days, int)
        or isinstance(validity_days, bool)
        or validity_days < 1
    ):
        raise AgentCAConfigError("validity_days must be an integer >= 1")
    return validity_days


def _validate_public_key(
    public_key: object, error_cls: type[AgentCAError]
) -> _SupportedPublicKey:
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        if not isinstance(public_key.curve, ec.SECP256R1):
            raise error_cls("ECDSA key must use curve P-256 (secp256r1)")
        return public_key
    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < _MIN_RSA_KEY_SIZE:
            raise error_cls(f"RSA key size must be at least {_MIN_RSA_KEY_SIZE} bits")
        return public_key
    raise error_cls(
        f"key must be ECDSA P-256 or RSA >= {_MIN_RSA_KEY_SIZE} bits"
    )


def _spki_der(public_key: object) -> bytes:
    if not hasattr(public_key, "public_bytes"):
        raise AgentCAConfigError("CA certificate has an unsupported public key")
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


class AgentCA:
    """Private certificate authority for agent mTLS client certificates."""

    def __init__(self, cert: x509.Certificate, private_key: _CAPrivateKey) -> None:
        """Initialize from a validated CA cert and key; prefer generate() or from_pem()."""
        self._cert = cert
        self._private_key = private_key
        self._fingerprint_sha256 = cert_fingerprint_sha256(
            cert.public_bytes(serialization.Encoding.DER)
        )
        cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        self._common_name = str(cn_attrs[0].value) if cn_attrs else None

    @classmethod
    def generate(
        cls,
        *,
        common_name: str = "Certguard Agent CA",
        validity_days: int = 3650,
        now: datetime | None = None,
    ) -> Self:
        if (
            not isinstance(common_name, str)
            or not common_name.strip()
            or len(common_name) > _MAX_COMMON_NAME_LEN
        ):
            raise AgentCAConfigError(
                f"common_name must be a non-empty string of at most {_MAX_COMMON_NAME_LEN} characters"
            )
        days = _validate_validity_days(validity_days)
        not_before = _normalize_utc(now, AgentCAConfigError).replace(microsecond=0)
        not_after = not_before + timedelta(days=days)

        private_key = ec.generate_private_key(ec.SECP256R1())
        public_key = private_key.public_key()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=0),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(public_key),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key),
                critical=False,
            )
            .sign(private_key=private_key, algorithm=hashes.SHA256())
        )
        return cls(cert, private_key)

    @classmethod
    def from_pem(cls, cert_pem: bytes, key_pem: bytes) -> Self:
        if not isinstance(cert_pem, bytes) or not isinstance(key_pem, bytes):
            raise AgentCAConfigError("CA certificate and private key PEM must be bytes")

        try:
            cert = x509.load_pem_x509_certificate(cert_pem)
        except (TypeError, ValueError, UnsupportedAlgorithm):
            raise AgentCAConfigError("malformed CA certificate PEM") from None

        try:
            private_key = serialization.load_pem_private_key(key_pem, password=None)
        except (TypeError, ValueError, UnsupportedAlgorithm):
            raise AgentCAConfigError(
                "CA private key must be an unencrypted valid PEM key"
            ) from None

        if not isinstance(private_key, (ec.EllipticCurvePrivateKey, rsa.RSAPrivateKey)):
            raise AgentCAConfigError(
                f"CA private key must be ECDSA P-256 or RSA >= {_MIN_RSA_KEY_SIZE} bits"
            )
        ca_pub = _validate_public_key(private_key.public_key(), AgentCAConfigError)

        try:
            cert_pub = cert.public_key()
            cert_spki = _spki_der(cert_pub)
        except (ValueError, UnsupportedAlgorithm):
            raise AgentCAConfigError(
                "CA certificate has an unsupported public key"
            ) from None

        if cert_spki != _spki_der(ca_pub):
            raise AgentCAConfigError(
                "CA certificate public key does not match private key"
            )

        try:
            basic_constraints = cert.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
        except (x509.ExtensionNotFound, x509.DuplicateExtension):
            raise AgentCAConfigError(
                "CA certificate is missing BasicConstraints extension"
            ) from None
        if not basic_constraints.ca:
            raise AgentCAConfigError("CA certificate must have BasicConstraints ca=True")

        try:
            key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        except (x509.ExtensionNotFound, x509.DuplicateExtension):
            raise AgentCAConfigError(
                "CA certificate is missing KeyUsage extension"
            ) from None
        if not key_usage.key_cert_sign:
            raise AgentCAConfigError(
                "CA certificate must have KeyUsage key_cert_sign=True"
            )

        return cls(cert, private_key)

    def export_ca_cert_pem(self) -> bytes:
        return self._cert.public_bytes(serialization.Encoding.PEM)

    def export_private_key_pem(self) -> bytes:
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def sign_agent_csr(
        self,
        csr_pem: bytes | str,
        agent_id: str,
        *,
        validity_days: int = 30,
        now: datetime | None = None,
    ) -> IssuedAgentCert:
        if not _is_valid_agent_id(agent_id):
            raise InvalidCsrError(
                f"agent_id must match ^[A-Za-z0-9._-]+$, not be '.' or '..', and be at most {_MAX_COMMON_NAME_LEN} chars"
            )
        days = _validate_validity_days(validity_days)
        not_before = _normalize_utc(now, AgentCAConfigError).replace(microsecond=0)
        if not_before >= self._cert.not_valid_after_utc:
            raise AgentCAConfigError("CA certificate is expired")

        if isinstance(csr_pem, str):
            if not csr_pem.isascii():
                raise InvalidCsrError("CSR PEM must be ASCII")
            raw_csr = csr_pem.encode("ascii")
        elif isinstance(csr_pem, bytes):
            raw_csr = csr_pem
        else:
            raise InvalidCsrError("CSR PEM must be bytes or str")

        try:
            csr = x509.load_pem_x509_csr(raw_csr)
        except (TypeError, ValueError, UnsupportedAlgorithm):
            raise InvalidCsrError("malformed CSR PEM") from None

        try:
            signature_valid = csr.is_signature_valid
        except (ValueError, UnsupportedAlgorithm):
            signature_valid = False
        if not signature_valid:
            raise InvalidCsrError("CSR signature is invalid")

        try:
            raw_pub = csr.public_key()
        except (ValueError, UnsupportedAlgorithm):
            raise InvalidCsrError("CSR has an unsupported public key") from None
        csr_pub = _validate_public_key(raw_pub, InvalidCsrError)

        # Never issue an agent certificate valid past its issuing CA certificate.
        not_after = min(
            not_before + timedelta(days=days),
            self._cert.not_valid_after_utc,
        )
        # Ignore CSR subject and extensions; mint identity and constraints solely from controller input.
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, agent_id)]))
            .issuer_name(self._cert.subject)
            .public_key(csr_pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName(
                    [x509.UniformResourceIdentifier(f"{AGENT_URI_PREFIX}{agent_id}")]
                ),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(csr_pub),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self._cert.public_key()
                ),
                critical=False,
            )
            .sign(private_key=self._private_key, algorithm=hashes.SHA256())
        )

        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        return IssuedAgentCert(
            cert_pem=cert_pem,
            cert_der=cert_der,
            fingerprint_sha256=cert_fingerprint_sha256(cert_der),
            not_after=cert.not_valid_after_utc,
            serial_number=cert.serial_number,
            agent_id=agent_id,
        )

    def verify_session_cert(
        self,
        der_cert: bytes,
        *,
        now: datetime | None = None,
        revoked_fingerprints: Collection[str] = (),
    ) -> VerifiedAgentSession:
        check_time = _normalize_utc(now, AgentCAConfigError)
        if not isinstance(der_cert, bytes) or not der_cert:
            raise AgentCertVerificationError("certificate DER must be non-empty bytes")

        try:
            cert = x509.load_der_x509_certificate(der_cert)
        except (TypeError, ValueError):
            raise AgentCertVerificationError("malformed DER certificate") from None

        try:
            cert.verify_directly_issued_by(self._cert)
        except (TypeError, ValueError, InvalidSignature, UnsupportedAlgorithm):
            raise AgentCertVerificationError(
                "certificate was not issued by this CA"
            ) from None

        if not (cert.not_valid_before_utc <= check_time <= cert.not_valid_after_utc):
            raise AgentCertVerificationError(
                "certificate is outside its validity window"
            )

        try:
            basic_constraints = cert.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
        except (x509.ExtensionNotFound, x509.DuplicateExtension):
            raise AgentCertVerificationError(
                "certificate is missing BasicConstraints extension"
            ) from None
        if basic_constraints.ca:
            raise AgentCertVerificationError(
                "CA certificate cannot authenticate as an agent session"
            )

        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except (x509.ExtensionNotFound, x509.DuplicateExtension):
            raise AgentCertVerificationError(
                "certificate is missing ExtendedKeyUsage extension"
            ) from None
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            raise AgentCertVerificationError(
                "certificate does not allow clientAuth extended key usage"
            )

        try:
            san = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
        except (x509.ExtensionNotFound, x509.DuplicateExtension):
            raise AgentCertVerificationError(
                "certificate is missing SubjectAlternativeName extension"
            ) from None
        agent_uris = [
            uri
            for uri in san.get_values_for_type(x509.UniformResourceIdentifier)
            if uri.startswith(AGENT_URI_PREFIX)
        ]
        if len(agent_uris) != 1:
            raise AgentCertVerificationError(
                "certificate must contain exactly one agent identity URI SAN"
            )
        agent_id = agent_uris[0][len(AGENT_URI_PREFIX) :]
        if not _is_valid_agent_id(agent_id):
            raise AgentCertVerificationError(
                "certificate contains an invalid agent identity URI"
            )

        fingerprint = cert_fingerprint_sha256(der_cert)
        revoked = {fp.lower() for fp in revoked_fingerprints}
        if fingerprint in revoked:
            raise AgentCertRevokedError("agent certificate has been revoked")

        return VerifiedAgentSession(
            agent_id=agent_id,
            fingerprint_sha256=fingerprint,
            not_after=cert.not_valid_after_utc,
            serial_number=cert.serial_number,
        )

    def __repr__(self) -> str:
        return (
            f"AgentCA(common_name={self._common_name!r}, "
            f"fingerprint_sha256={self._fingerprint_sha256!r})"
        )


__all__ = [
    "AGENT_URI_PREFIX",
    "AgentCA",
    "AgentCAConfigError",
    "AgentCAError",
    "AgentCertRevokedError",
    "AgentCertVerificationError",
    "CryptoError",
    "DEFAULT_KEY_ID",
    "DecryptionError",
    "InvalidCsrError",
    "IssuedAgentCert",
    "MASTER_KEY_ENV",
    "MASTER_KEY_ID_ENV",
    "SecretBox",
    "SecretBoxConfigError",
    "SecretBoxError",
    "UnknownKeyIdError",
    "VerifiedAgentSession",
    "cert_fingerprint_sha256",
]
