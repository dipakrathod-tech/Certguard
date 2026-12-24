from __future__ import annotations

import base64
import random
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certguard.controller.acme.ari import (
    DEFAULT_RETRY_AFTER_SECONDS,
    MIN_RETRY_AFTER_SECONDS,
    AriCertIdError,
    AriClient,
    AriProtocolError,
    AriTransportError,
    choose_renewal_time,
    compute_cert_id,
    parse_retry_after_at,
)

DIRECTORY_URL = "https://acme.example/directory"
RENEWAL_INFO_URL = "https://acme.example/renewal-info"
SAMPLE_AKI = bytes.fromhex("aabbccddeeff00112233445566778899aabbccdd")
NOW = datetime(2026, 12, 24, 19, 0, 0, tzinfo=timezone.utc)


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_cert(
    *,
    serial: int,
    aki_key_id: bytes | None = SAMPLE_AKI,
    include_aki: bool = True,
    common_name: str = "leaf.example.com",
) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=90))
    )
    if include_aki:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier(
                key_identifier=aki_key_id,
                authority_cert_issuer=None,
                authority_cert_serial_number=None,
            ),
            critical=False,
        )
    return builder.sign(key, hashes.SHA256())


def _cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _patch_one_byte_serial_to_pem(replacement_byte: bytes) -> bytes:
    template_serial = 0x55
    cert = _make_cert(serial=template_serial)
    der = cert.public_bytes(serialization.Encoding.DER)
    needle = b"\x02\x01\x55"
    idx = der.index(needle)
    patched = der[:idx] + b"\x02\x01" + replacement_byte + der[idx + len(needle) :]
    patched_cert = x509.load_der_x509_certificate(patched)
    return _cert_pem(patched_cert)


@pytest.mark.parametrize(
    ("serial", "expected_serial_bytes"),
    [
        (0x7F, b"\x7f"),
        (0x80, b"\x00\x80"),
        (0x0100, b"\x01\x00"),
    ],
)
def test_compute_cert_id_matches_rfc9773_der_serial_encoding(
    serial: int,
    expected_serial_bytes: bytes,
) -> None:
    cert = _make_cert(serial=serial)
    pem = _cert_pem(cert)
    expected = f"{_b64url_nopad(SAMPLE_AKI)}.{_b64url_nopad(expected_serial_bytes)}"

    assert compute_cert_id(pem) == expected
    assert compute_cert_id(pem.decode("ascii")) == expected


@pytest.mark.filterwarnings("ignore:Parsed a serial number")
def test_compute_cert_id_encodes_zero_serial_and_rejects_negative_serial() -> None:
    zero_pem = _patch_one_byte_serial_to_pem(b"\x00")
    assert compute_cert_id(zero_pem) == f"{_b64url_nopad(SAMPLE_AKI)}.AA"

    negative_pem = _patch_one_byte_serial_to_pem(b"\xff")
    with pytest.raises(AriCertIdError):
        compute_cert_id(negative_pem)


def test_compute_cert_id_uses_leaf_from_fullchain_pem() -> None:
    leaf_aki = b"\x01\x02\x03\x04"
    issuer_aki = b"\xaa\xbb\xcc\xdd"
    leaf = _make_cert(serial=0x80, aki_key_id=leaf_aki, common_name="leaf.example")
    issuer = _make_cert(serial=0x01, aki_key_id=issuer_aki, common_name="issuer.example")
    fullchain = _cert_pem(leaf) + _cert_pem(issuer)

    expected = f"{_b64url_nopad(leaf_aki)}.{_b64url_nopad(b'\x00\x80')}"
    assert compute_cert_id(fullchain) == expected


def test_compute_cert_id_rejects_invalid_inputs() -> None:
    no_aki_pem = _cert_pem(_make_cert(serial=1, include_aki=False))
    none_key_id_pem = _cert_pem(_make_cert(serial=1, aki_key_id=None))

    for bad_input in (b"not a pem", "", no_aki_pem, none_key_id_pem):
        with pytest.raises(AriCertIdError):
            compute_cert_id(bad_input)


def test_choose_renewal_time_bounds_seeded_determinism_and_validation() -> None:
    plus_530 = timezone(timedelta(hours=5, minutes=30))
    start = datetime(2026, 12, 25, 5, 30, 0, tzinfo=plus_530)
    end = datetime(2026, 12, 26, 5, 30, 0, tzinfo=plus_530)
    start_utc = start.astimezone(timezone.utc)
    end_utc = end.astimezone(timezone.utc)

    first = choose_renewal_time(start, end, rng=random.Random(42))
    second = choose_renewal_time(start, end, rng=random.Random(42))
    assert first == second
    assert first.tzinfo == timezone.utc
    assert start_utc <= first <= end_utc

    assert choose_renewal_time(start, start, rng=random.Random(1)) == start_utc

    naive = datetime(2026, 12, 25, 0, 0, 0)
    with pytest.raises(AriProtocolError):
        choose_renewal_time(naive, end_utc)
    with pytest.raises(AriProtocolError):
        choose_renewal_time(start_utc, naive)
    with pytest.raises(AriProtocolError):
        choose_renewal_time(end_utc, start_utc)


def test_parse_retry_after_at_handles_delta_date_fallback_and_clamping() -> None:
    default_at = NOW + timedelta(seconds=DEFAULT_RETRY_AFTER_SECONDS)
    min_at = NOW + timedelta(seconds=MIN_RETRY_AFTER_SECONDS)

    assert parse_retry_after_at("120", now=NOW) == NOW + timedelta(seconds=120)
    assert parse_retry_after_at("0", now=NOW) == min_at
    assert (
        parse_retry_after_at("Thu, 24 Dec 2026 20:30:00 GMT", now=NOW)
        == datetime(2026, 12, 24, 20, 30, 0, tzinfo=timezone.utc)
    )
    assert parse_retry_after_at("Wed, 21 Oct 2015 07:28:00 GMT", now=NOW) == min_at
    assert parse_retry_after_at(None, now=NOW) == default_at
    assert parse_retry_after_at("   ", now=NOW) == default_at
    assert parse_retry_after_at("not-valid", now=NOW) == default_at
    assert parse_retry_after_at("-10", now=NOW) == default_at
    assert parse_retry_after_at("9" * 30, now=NOW) == default_at

    plus_2 = timezone(timedelta(hours=2))
    aware_now = NOW.astimezone(plus_2)
    assert parse_retry_after_at("60", now=aware_now) == NOW + timedelta(seconds=60)

    with pytest.raises(ValueError):
        parse_retry_after_at("60", now=datetime(2026, 12, 24, 19, 0, 0))


async def test_client_fetches_caches_directory_and_parses_explanation_url() -> None:
    requests: list[str] = []
    cert_id = "qrvM3e7_ABEiM0RVZneImaq7zN0.AIA"

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        if str(request.url) == DIRECTORY_URL:
            return httpx.Response(200, json={"renewalInfo": f"{RENEWAL_INFO_URL}/"})
        if str(request.url) == f"{RENEWAL_INFO_URL}/{cert_id}":
            return httpx.Response(
                200,
                headers={"Retry-After": "900"},
                json={
                    "suggestedWindow": {
                        "start": "2026-12-25T00:00:00Z",
                        "end": "2026-12-26T05:30:00+05:30",
                    },
                    "explanationURL": "https://acme.example/status/123",
                },
            )
        return httpx.Response(404)

    async with AriClient(
        transport=httpx.MockTransport(handler),
        clock=lambda: NOW,
        rng=random.Random(7),
    ) as client:
        first = await client.get_renewal_info(DIRECTORY_URL, cert_id)
        second = await client.get_renewal_info(DIRECTORY_URL, cert_id)

    expected_start = datetime(2026, 12, 25, 0, 0, 0, tzinfo=timezone.utc)
    expected_end = datetime(2026, 12, 26, 0, 0, 0, tzinfo=timezone.utc)
    assert requests == [
        DIRECTORY_URL,
        f"{RENEWAL_INFO_URL}/{cert_id}",
        f"{RENEWAL_INFO_URL}/{cert_id}",
    ]
    assert first.cert_id == cert_id
    assert first.window_start == expected_start
    assert first.window_end == expected_end
    assert first.retry_after_at == NOW + timedelta(seconds=900)
    assert first.explanation_url == "https://acme.example/status/123"
    assert expected_start <= first.selected_renewal_at <= expected_end
    assert second.explanation_url == "https://acme.example/status/123"


@pytest.mark.parametrize(
    "bad_cert_id",
    [
        "",
        "no-dot",
        ".missing-aki",
        "missing-serial.",
        "a.b.c",
        "a/b.c",
        "a.b/c",
        "a.b\n",
        "a.b=",
    ],
)
async def test_client_rejects_invalid_cert_id_without_http_calls(bad_cert_id: str) -> None:
    called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={"renewalInfo": RENEWAL_INFO_URL})

    async with AriClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(AriCertIdError):
            await client.get_renewal_info(DIRECTORY_URL, bad_cert_id)

    assert not called


@pytest.mark.parametrize(
    "directory_payload",
    [
        {},
        {"renewalInfo": ""},
        {"renewalInfo": "ftp://acme.example/ari"},
        {"renewalInfo": 123},
        ["not-a-dict"],
    ],
)
async def test_client_rejects_missing_or_invalid_directory_renewal_info(
    directory_payload: object,
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=directory_payload)

    async with AriClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(AriProtocolError):
            await client.get_renewal_info(DIRECTORY_URL, "abc.def")


@pytest.mark.parametrize(
    "ari_payload",
    [
        {},
        {"suggestedWindow": {}},
        {
            "suggestedWindow": {
                "start": "2026-12-25T00:00:00",
                "end": "2026-12-26T00:00:00Z",
            }
        },
        {
            "suggestedWindow": {
                "start": "2026-12-26T00:00:00Z",
                "end": "2026-12-25T00:00:00Z",
            }
        },
        {
            "suggestedWindow": {
                "start": "2026-12-25T00:00:00Z",
                "end": "2026-12-26T00:00:00Z",
            },
            "explanationURL": 42,
        },
    ],
)
async def test_client_rejects_invalid_ari_payloads(ari_payload: object) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == DIRECTORY_URL:
            return httpx.Response(200, json={"renewalInfo": RENEWAL_INFO_URL})
        return httpx.Response(200, json=ari_payload)

    async with AriClient(transport=httpx.MockTransport(handler), clock=lambda: NOW) as client:
        with pytest.raises(AriProtocolError):
            await client.get_renewal_info(DIRECTORY_URL, "abc.def")


async def test_client_wraps_transport_errors_and_preserves_caller_http_client() -> None:
    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(failing_handler)) as external:
        async with AriClient(http_client=external) as client:
            with pytest.raises(AriTransportError):
                await client.get_renewal_info(DIRECTORY_URL, "abc.def")
        assert not external.is_closed
