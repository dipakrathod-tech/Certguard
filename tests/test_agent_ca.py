"""Behavioral tests for AgentCA client certificate issuance and verification."""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from certguard.controller.crypto import (
    AGENT_URI_PREFIX,
    AgentCA,
    AgentCAConfigError,
    AgentCAError,
    AgentCertRevokedError,
    AgentCertVerificationError,
    CryptoError,
    InvalidCsrError,
    IssuedAgentCert,
    SecretBox,
    VerifiedAgentSession,
    cert_fingerprint_sha256,
)

BASE_NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)


def _generate_ec_key(curve: ec.EllipticCurve = ec.SECP256R1()) -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(curve)


def _make_csr_pem(
    private_key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey,
    *,
    common_name: str = "ignored-cn",
    extra_extensions: Sequence[tuple[x509.ExtensionType, bool]] = (),
) -> bytes:
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    )
    for ext, critical in extra_extensions:
        builder = builder.add_extension(ext, critical=critical)
    csr = builder.sign(private_key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM)


def _tamper_csr_signature(csr_pem: bytes) -> bytes:
    der = bytearray(x509.load_pem_x509_csr(csr_pem).public_bytes(serialization.Encoding.DER))
    der[-1] ^= 0x01
    rebuilt = (
        "-----BEGIN CERTIFICATE REQUEST-----\n"
        + base64.encodebytes(bytes(der)).decode("ascii")
        + "-----END CERTIFICATE REQUEST-----\n"
    )
    return rebuilt.encode("ascii")


def _sign_manual_cert(
    ca: AgentCA,
    subject_key: ec.EllipticCurvePrivateKey,
    *,
    common_name: str = "agent-manual",
    not_before: datetime = BASE_NOW,
    not_after: datetime = BASE_NOW + timedelta(days=10),
    is_ca: bool = False,
    ekus: Sequence[x509.ObjectIdentifier] | None = (ExtendedKeyUsageOID.CLIENT_AUTH,),
    san_uris: Sequence[str] | None = (f"{AGENT_URI_PREFIX}agent-manual",),
) -> bytes:
    ca_cert = x509.load_pem_x509_certificate(ca.export_ca_cert_pem())
    ca_key = serialization.load_pem_private_key(ca.export_private_key_pem(), password=None)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(ca_cert.subject)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if ekus is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(ekus), critical=False)
    if san_uris is not None:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(uri) for uri in san_uris]
            ),
            critical=False,
        )
    cert = builder.sign(ca_key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def test_error_hierarchy() -> None:
    assert issubclass(AgentCAError, CryptoError)
    assert issubclass(AgentCAConfigError, AgentCAError)
    assert issubclass(InvalidCsrError, AgentCAError)
    assert issubclass(AgentCertVerificationError, AgentCAError)
    assert issubclass(AgentCertRevokedError, AgentCertVerificationError)


def test_generate_secret_box_round_trip_and_from_pem() -> None:
    box = SecretBox({"k1": bytes(range(32))}, active_key_id="k1")
    original = AgentCA.generate(common_name="Test Agent CA", validity_days=365, now=BASE_NOW)

    cert_pem = original.export_ca_cert_pem()
    key_pem = original.export_private_key_pem()
    assert b"BEGIN PRIVATE KEY" in key_pem

    encrypted_key = box.encrypt(key_pem, context=b"agent_ca_key")
    restored_key_pem = box.decrypt(encrypted_key, context=b"agent_ca_key")
    restored = AgentCA.from_pem(cert_pem, restored_key_pem)

    csr_pem = _make_csr_pem(_generate_ec_key())
    issued = original.sign_agent_csr(csr_pem, "web-01", validity_days=30, now=BASE_NOW)
    verified = restored.verify_session_cert(issued.cert_der, now=BASE_NOW + timedelta(days=1))

    assert isinstance(verified, VerifiedAgentSession)
    assert verified.agent_id == "web-01"
    assert verified.fingerprint_sha256 == issued.fingerprint_sha256
    assert verified.serial_number == issued.serial_number
    assert verified.not_after == issued.not_after


def test_from_pem_rejects_invalid_inputs_without_leaking_key() -> None:
    ca_one = AgentCA.generate(now=BASE_NOW)
    ca_two = AgentCA.generate(now=BASE_NOW)
    key_two_pem = ca_two.export_private_key_pem()
    key_two_body = key_two_pem.decode("ascii").splitlines()[1]

    with pytest.raises(AgentCAConfigError) as mismatch_exc:
        AgentCA.from_pem(ca_one.export_ca_cert_pem(), key_two_pem)
    assert key_two_body not in str(mismatch_exc.value)
    assert "PRIVATE KEY" not in repr(ca_one)
    assert ca_one.export_private_key_pem().decode("ascii").splitlines()[1] not in repr(ca_one)

    leaf_key = _generate_ec_key()
    leaf = ca_one.sign_agent_csr(_make_csr_pem(leaf_key), "agent-leaf", now=BASE_NOW)
    leaf_key_pem = leaf_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with pytest.raises(AgentCAConfigError):
        AgentCA.from_pem(leaf.cert_pem, leaf_key_pem)

    with pytest.raises(AgentCAConfigError):
        AgentCA.from_pem(b"not-a-cert", key_two_pem)

    with pytest.raises(AgentCAConfigError) as bad_key_exc:
        AgentCA.from_pem(ca_one.export_ca_cert_pem(), b"not-a-private-key-secret")
    assert "not-a-private-key-secret" not in str(bad_key_exc.value)

    ca_one_key = serialization.load_pem_private_key(
        ca_one.export_private_key_pem(), password=None
    )
    encrypted_key_pem = ca_one_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(b"passphrase"),
    )
    with pytest.raises(AgentCAConfigError):
        AgentCA.from_pem(ca_one.export_ca_cert_pem(), encrypted_key_pem)


def test_generate_validates_parameters() -> None:
    for bad_name in ("", "   ", "a" * 65):
        with pytest.raises(AgentCAConfigError):
            AgentCA.generate(common_name=bad_name, now=BASE_NOW)
    for bad_days in (0, -1, True):
        with pytest.raises(AgentCAConfigError):
            AgentCA.generate(validity_days=bad_days, now=BASE_NOW)
    with pytest.raises(AgentCAConfigError):
        AgentCA.generate(now=datetime(2026, 6, 1, 12, 0))


def test_cert_fingerprint_rejects_non_bytes() -> None:
    with pytest.raises(TypeError):
        cert_fingerprint_sha256("not-bytes")  # type: ignore[arg-type]


def test_from_pem_rejects_ca_cert_without_key_cert_sign() -> None:
    key = _generate_ec_key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bad-ca")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bad-ca")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(BASE_NOW)
        .not_valid_after(BASE_NOW + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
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
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    with pytest.raises(AgentCAConfigError):
        AgentCA.from_pem(cert.public_bytes(serialization.Encoding.PEM), key_pem)


def test_sign_ecdsa_and_rsa_csrs_and_verify() -> None:
    ca = AgentCA.generate(now=BASE_NOW)
    ec_csr_bytes = _make_csr_pem(_generate_ec_key())
    ec_csr_str = ec_csr_bytes.decode("ascii")
    rsa_csr_bytes = _make_csr_pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))

    for csr_input, agent_id in (
        (ec_csr_bytes, "edge-01"),
        (ec_csr_str, "edge.02_a"),
        (rsa_csr_bytes, "rsa-agent"),
    ):
        issued = ca.sign_agent_csr(csr_input, agent_id, validity_days=30, now=BASE_NOW)
        assert isinstance(issued, IssuedAgentCert)
        expected_fp = hashlib.sha256(issued.cert_der).hexdigest()
        assert issued.fingerprint_sha256 == expected_fp
        assert cert_fingerprint_sha256(issued.cert_der) == expected_fp
        assert re.fullmatch(r"[0-9a-f]{64}", issued.fingerprint_sha256)
        assert issued.not_after == BASE_NOW + timedelta(days=30)
        assert issued.not_after.tzinfo == timezone.utc
        assert issued.agent_id == agent_id

        verified = ca.verify_session_cert(issued.cert_der, now=BASE_NOW + timedelta(days=1))
        assert verified == VerifiedAgentSession(
            agent_id=agent_id,
            fingerprint_sha256=expected_fp,
            not_after=BASE_NOW + timedelta(days=30),
            serial_number=issued.serial_number,
        )


def test_untrusted_csr_subject_and_extensions_are_ignored() -> None:
    ca = AgentCA.generate(now=BASE_NOW)
    csr_pem = _make_csr_pem(
        _generate_ec_key(),
        common_name="spoofed-admin",
        extra_extensions=[
            (x509.BasicConstraints(ca=True, path_length=1), True),
            (
                x509.SubjectAlternativeName(
                    [x509.UniformResourceIdentifier(f"{AGENT_URI_PREFIX}other-agent")]
                ),
                False,
            ),
            (
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                False,
            ),
        ],
    )

    issued = ca.sign_agent_csr(csr_pem, "real-agent", now=BASE_NOW)
    cert = x509.load_der_x509_certificate(issued.cert_der)

    assert [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)] == [
        "real-agent"
    ]
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is False
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.UniformResourceIdentifier) == [
        f"{AGENT_URI_PREFIX}real-agent"
    ]
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH]

    verified = ca.verify_session_cert(issued.cert_der, now=BASE_NOW)
    assert verified.agent_id == "real-agent"


def test_sign_agent_csr_rejects_bad_csrs_keys_agent_ids_and_expired_ca() -> None:
    ca = AgentCA.generate(validity_days=10, now=BASE_NOW)
    valid_csr = _make_csr_pem(_generate_ec_key())

    with pytest.raises(InvalidCsrError):
        ca.sign_agent_csr(_tamper_csr_signature(valid_csr), "agent-1", now=BASE_NOW)

    weak_rsa = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    with pytest.raises(InvalidCsrError):
        ca.sign_agent_csr(_make_csr_pem(weak_rsa), "agent-1", now=BASE_NOW)

    wrong_curve = _generate_ec_key(ec.SECP192R1())
    with pytest.raises(InvalidCsrError):
        ca.sign_agent_csr(_make_csr_pem(wrong_curve), "agent-1", now=BASE_NOW)

    for bad_id in ("", "../x", "a/b", ".", "..", "bad id", "bad:id", "a" * 65):
        with pytest.raises(InvalidCsrError):
            ca.sign_agent_csr(valid_csr, bad_id, now=BASE_NOW)

    for bad_csr in (b"not-a-csr", "not-a-csr", "non-ascii-✓", 123):
        with pytest.raises(InvalidCsrError):
            ca.sign_agent_csr(bad_csr, "agent-1", now=BASE_NOW)  # type: ignore[arg-type]

    with pytest.raises(AgentCAConfigError):
        ca.sign_agent_csr(valid_csr, "agent-1", now=BASE_NOW + timedelta(days=10))

    with pytest.raises(AgentCAConfigError):
        ca.sign_agent_csr(valid_csr, "agent-1", now=BASE_NOW + timedelta(days=11))

    with pytest.raises(AgentCAConfigError):
        ca.sign_agent_csr(valid_csr, "agent-1", validity_days=0, now=BASE_NOW)

    with pytest.raises(AgentCAConfigError):
        ca.sign_agent_csr(valid_csr, "agent-1", now=datetime(2026, 6, 1, 12, 0))


def test_leaf_not_after_clamped_to_ca_expiry() -> None:
    ca_expiry = BASE_NOW + timedelta(days=10)
    ca = AgentCA.generate(validity_days=10, now=BASE_NOW)
    issued = ca.sign_agent_csr(
        _make_csr_pem(_generate_ec_key()),
        "short-ca-agent",
        validity_days=30,
        now=BASE_NOW + timedelta(days=4),
    )

    assert issued.not_after == ca_expiry


def test_verify_session_cert_rejects_invalid_and_revoked_certs() -> None:
    ca = AgentCA.generate(now=BASE_NOW)
    other_ca = AgentCA.generate(now=BASE_NOW)
    valid_issued = ca.sign_agent_csr(
        _make_csr_pem(_generate_ec_key()),
        "agent-1",
        validity_days=10,
        now=BASE_NOW,
    )
    other_issued = other_ca.sign_agent_csr(
        _make_csr_pem(_generate_ec_key()),
        "agent-1",
        validity_days=10,
        now=BASE_NOW,
    )

    with pytest.raises(AgentCertVerificationError):
        ca.verify_session_cert(other_issued.cert_der, now=BASE_NOW)

    with pytest.raises(AgentCertVerificationError):
        ca.verify_session_cert(valid_issued.cert_der, now=BASE_NOW - timedelta(seconds=1))

    with pytest.raises(AgentCertVerificationError):
        ca.verify_session_cert(valid_issued.cert_der, now=BASE_NOW + timedelta(days=10, seconds=1))

    ca_der = x509.load_pem_x509_certificate(ca.export_ca_cert_pem()).public_bytes(
        serialization.Encoding.DER
    )
    with pytest.raises(AgentCertVerificationError):
        ca.verify_session_cert(ca_der, now=BASE_NOW)

    no_eku_der = _sign_manual_cert(ca, _generate_ec_key(), ekus=None)
    with pytest.raises(AgentCertVerificationError):
        ca.verify_session_cert(no_eku_der, now=BASE_NOW)

    server_only_der = _sign_manual_cert(
        ca, _generate_ec_key(), ekus=[ExtendedKeyUsageOID.SERVER_AUTH]
    )
    with pytest.raises(AgentCertVerificationError):
        ca.verify_session_cert(server_only_der, now=BASE_NOW)

    no_san_der = _sign_manual_cert(ca, _generate_ec_key(), san_uris=None)
    with pytest.raises(AgentCertVerificationError):
        ca.verify_session_cert(no_san_der, now=BASE_NOW)

    no_agent_uri_der = _sign_manual_cert(
        ca, _generate_ec_key(), san_uris=["https://example.com/agent"]
    )
    with pytest.raises(AgentCertVerificationError):
        ca.verify_session_cert(no_agent_uri_der, now=BASE_NOW)

    dup_agent_uri_der = _sign_manual_cert(
        ca,
        _generate_ec_key(),
        san_uris=[f"{AGENT_URI_PREFIX}agent-a", f"{AGENT_URI_PREFIX}agent-b"],
    )
    with pytest.raises(AgentCertVerificationError):
        ca.verify_session_cert(dup_agent_uri_der, now=BASE_NOW)

    bad_agent_uri_der = _sign_manual_cert(
        ca,
        _generate_ec_key(),
        san_uris=[f"{AGENT_URI_PREFIX}../escape"],
    )
    with pytest.raises(AgentCertVerificationError):
        ca.verify_session_cert(bad_agent_uri_der, now=BASE_NOW)

    for bad_der in (b"", b"not-der", valid_issued.cert_der + b"\x00", "bytes-expected"):
        with pytest.raises(AgentCertVerificationError):
            ca.verify_session_cert(bad_der, now=BASE_NOW)  # type: ignore[arg-type]

    # Foreign cert raises verification error (not revoked) even if its digest is listed.
    with pytest.raises(AgentCertVerificationError) as foreign_exc:
        ca.verify_session_cert(
            other_issued.cert_der,
            now=BASE_NOW,
            revoked_fingerprints={other_issued.fingerprint_sha256},
        )
    assert type(foreign_exc.value) is AgentCertVerificationError

    with pytest.raises(AgentCertRevokedError):
        ca.verify_session_cert(
            valid_issued.cert_der,
            now=BASE_NOW,
            revoked_fingerprints={valid_issued.fingerprint_sha256.upper()},
        )


def test_reenrollment_revokes_old_cert_and_accepts_new_cert() -> None:
    ca = AgentCA.generate(now=BASE_NOW)
    first = ca.sign_agent_csr(_make_csr_pem(_generate_ec_key()), "agent-42", now=BASE_NOW)
    second = ca.sign_agent_csr(
        _make_csr_pem(_generate_ec_key()),
        "agent-42",
        now=BASE_NOW + timedelta(days=1),
    )

    assert first.fingerprint_sha256 != second.fingerprint_sha256
    assert first.serial_number != second.serial_number

    revoked = {first.fingerprint_sha256}
    with pytest.raises(AgentCertRevokedError):
        ca.verify_session_cert(
            first.cert_der,
            now=BASE_NOW + timedelta(days=2),
            revoked_fingerprints=revoked,
        )

    verified = ca.verify_session_cert(
        second.cert_der,
        now=BASE_NOW + timedelta(days=2),
        revoked_fingerprints=revoked,
    )
    assert verified.agent_id == "agent-42"
    assert verified.fingerprint_sha256 == second.fingerprint_sha256
