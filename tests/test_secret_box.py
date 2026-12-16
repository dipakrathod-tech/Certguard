"""Behavioral tests for SecretBox versioned AES-256-GCM envelopes."""

from __future__ import annotations

import base64
import re

import pytest

from certguard.controller.crypto import (
    CryptoError,
    DecryptionError,
    SecretBox,
    SecretBoxConfigError,
    SecretBoxError,
    UnknownKeyIdError,
)

KEY_1 = bytes.fromhex("00" * 16 + "11" * 16)
KEY_2 = bytes.fromhex("22" * 16 + "33" * 16)
# Contains bytes whose base64url encoding includes both '-' and '_' so tests cover URL-safe chars.
URLSAFE_KEY = bytes.fromhex("fbfffe" * 10 + "fbff")
_NONCE_SIZE = 12
_TAG_SIZE = 16


def _b64url(data: bytes, *, unpadded: bool = False) -> str:
    encoded = base64.urlsafe_b64encode(data).decode("ascii")
    return encoded.rstrip("=") if unpadded else encoded


def _mutate_envelope_byte(envelope: str, index: int) -> str:
    key_id, payload = envelope.split(":")
    raw = bytearray(base64.urlsafe_b64decode(payload))
    raw[index] ^= 0x01
    return f"{key_id}:{_b64url(bytes(raw))}"


def test_error_hierarchy() -> None:
    assert issubclass(SecretBoxError, CryptoError)
    assert issubclass(SecretBoxConfigError, SecretBoxError)
    assert issubclass(UnknownKeyIdError, SecretBoxError)
    assert issubclass(DecryptionError, SecretBoxError)


@pytest.mark.parametrize(
    "plaintext",
    [
        b"",
        bytes(range(256)),
        "cloudflare-api-token-✓-secret".encode("utf-8"),
    ],
)
def test_round_trip_and_envelope_format(plaintext: bytes) -> None:
    box = SecretBox({"k1": KEY_1}, active_key_id="k1")

    envelope = box.encrypt(plaintext)

    parts = envelope.split(":")
    assert len(parts) == 2
    key_id, payload = parts
    assert key_id == "k1"
    assert re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", payload)
    assert len(payload) % 4 == 0
    decoded = base64.urlsafe_b64decode(payload)
    assert base64.urlsafe_b64encode(decoded).decode("ascii") == payload
    assert len(decoded) == _NONCE_SIZE + len(plaintext) + _TAG_SIZE
    assert box.decrypt(envelope) == plaintext


def test_round_trip_with_context() -> None:
    box = SecretBox({"k1": KEY_1}, active_key_id="k1")
    plaintext = b"acme-account-private-key"
    context = b"acme_account:letsencrypt-prod"

    envelope = box.encrypt(plaintext, context=context)

    assert box.decrypt(envelope, context=context) == plaintext


def test_encrypting_identical_plaintext_uses_fresh_nonce() -> None:
    box = SecretBox({"k1": KEY_1}, active_key_id="k1")
    plaintext = b"identical-secret"

    first = box.encrypt(plaintext)
    second = box.encrypt(plaintext)

    assert first != second
    first_nonce = base64.urlsafe_b64decode(first.split(":")[1])[:_NONCE_SIZE]
    second_nonce = base64.urlsafe_b64decode(second.split(":")[1])[:_NONCE_SIZE]
    assert first_nonce != second_nonce
    assert box.decrypt(first) == plaintext
    assert box.decrypt(second) == plaintext


def test_key_rotation_decrypts_old_and_encrypts_with_active() -> None:
    old_box = SecretBox({"k1": KEY_1}, active_key_id="k1")
    old_envelope = old_box.encrypt(b"rotated-secret", context=b"dns-token")

    rotated_box = SecretBox({"k1": KEY_1, "k2": KEY_2}, active_key_id="k2")
    new_envelope = rotated_box.encrypt(b"new-secret", context=b"dns-token")

    assert rotated_box.active_key_id == "k2"
    assert rotated_box.decrypt(old_envelope, context=b"dns-token") == b"rotated-secret"
    assert new_envelope.startswith("k2:")
    assert rotated_box.decrypt(new_envelope, context=b"dns-token") == b"new-secret"
    with pytest.raises(UnknownKeyIdError):
        old_box.decrypt(new_envelope, context=b"dns-token")


def test_unknown_key_id_raises() -> None:
    writer = SecretBox({"k9": KEY_2}, active_key_id="k9")
    reader = SecretBox({"k1": KEY_1}, active_key_id="k1")
    envelope = writer.encrypt(b"secret")

    with pytest.raises(UnknownKeyIdError):
        reader.decrypt(envelope)


def test_tampered_ciphertext_and_nonce_raise_decryption_error() -> None:
    box = SecretBox({"k1": KEY_1}, active_key_id="k1")
    envelope = box.encrypt(b"sensitive-value")

    tampered_nonce = _mutate_envelope_byte(envelope, 0)
    tampered_ciphertext = _mutate_envelope_byte(envelope, _NONCE_SIZE)
    tampered_tag = _mutate_envelope_byte(envelope, -1)

    for candidate in (tampered_nonce, tampered_ciphertext, tampered_tag):
        with pytest.raises(DecryptionError):
            box.decrypt(candidate)


def test_non_canonical_padding_bits_rejected() -> None:
    box = SecretBox({"k1": KEY_1}, active_key_id="k1")
    # Empty plaintext produces 28 bytes (28 % 3 == 1), ending with "==" and 4 unused bits.
    envelope = box.encrypt(b"")
    key_id, payload = envelope.split(":")
    assert payload.endswith("==")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    idx = alphabet.index(payload[-3])
    # Flip the lowest unused padding bit; standard permissive decoders ignore this.
    malleated_payload = payload[:-3] + alphabet[idx ^ 1] + "=="

    with pytest.raises(DecryptionError):
        box.decrypt(f"{key_id}:{malleated_payload}")


def test_transplanted_key_id_prefix_fails_even_with_identical_key_bytes() -> None:
    distinct_box = SecretBox({"k1": KEY_1, "k2": KEY_2}, active_key_id="k1")
    distinct_envelope = distinct_box.encrypt(b"secret")
    _, distinct_payload = distinct_envelope.split(":")
    with pytest.raises(DecryptionError):
        distinct_box.decrypt(f"k2:{distinct_payload}")

    same_key_box = SecretBox({"k1": KEY_1, "k2": KEY_1}, active_key_id="k1")
    same_key_envelope = same_key_box.encrypt(b"secret")
    _, same_key_payload = same_key_envelope.split(":")
    with pytest.raises(DecryptionError):
        same_key_box.decrypt(f"k2:{same_key_payload}")


@pytest.mark.parametrize(
    ("encrypt_context", "decrypt_context"),
    [
        (b"table:a", b"table:b"),
        (b"table:a", b""),
        (b"", b"table:a"),
    ],
)
def test_wrong_context_raises_decryption_error(
    encrypt_context: bytes, decrypt_context: bytes
) -> None:
    box = SecretBox({"k1": KEY_1}, active_key_id="k1")
    envelope = box.encrypt(b"secret", context=encrypt_context)

    with pytest.raises(DecryptionError):
        box.decrypt(envelope, context=decrypt_context)


def test_malformed_envelopes_raise_decryption_error() -> None:
    box = SecretBox({"k1": KEY_1}, active_key_id="k1")
    valid_envelope = box.encrypt(b"hello")
    valid_payload = valid_envelope.split(":")[1]

    standard_b64 = base64.b64encode(b"\xfb\xff\xfe" * 10).decode("ascii")
    assert "+" in standard_b64 or "/" in standard_b64

    malformed = [
        None,
        b"k1:" + valid_payload.encode("ascii"),
        123,
        "",
        valid_payload,  # missing ':'
        f"k1:{valid_payload}:extra",  # extra ':'
        f":{valid_payload}",  # empty key_id
        f"k 1:{valid_payload}",  # whitespace in key_id
        f"k1\n:{valid_payload}",  # newline in key_id
        f"k/1:{valid_payload}",  # invalid char in key_id
        "k1:",  # empty payload
        "k1:not!valid!base64",  # invalid alphabet
        f"k1:{standard_b64}",  # standard '+'/'/' instead of base64url
        f"k1:{_b64url(b'a' * 28, unpadded=True)}",  # unpadded
        f"k1:{valid_payload}=",  # extra padding
        f"k1:{valid_payload}\n",  # trailing newline
        f"k1:{_b64url(b'x' * 27)}",  # truncated: 12-byte nonce + 15 bytes (< 28)
        f"k1:{_b64url(b'x' * 12)}",  # truncated: nonce only
        f"unknown:{_b64url(b'x' * 27)}",  # malformed payload checked before lookup
        "unknown:!!!",  # invalid base64 checked before lookup
    ]

    for candidate in malformed:
        with pytest.raises(DecryptionError):
            box.decrypt(candidate)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad_plaintext", ["text", bytearray(b"abc"), None, 42])
def test_encrypt_rejects_non_bytes_plaintext(bad_plaintext: object) -> None:
    box = SecretBox({"k1": KEY_1}, active_key_id="k1")

    with pytest.raises(TypeError):
        box.encrypt(bad_plaintext)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad_context", ["ctx", bytearray(b"ctx"), None])
def test_rejects_non_bytes_context(bad_context: object) -> None:
    box = SecretBox({"k1": KEY_1}, active_key_id="k1")
    envelope = box.encrypt(b"secret")

    with pytest.raises(TypeError):
        box.encrypt(b"secret", context=bad_context)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        box.decrypt(envelope, context=bad_context)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("keys", "active_key_id"),
    [
        ({}, "k1"),
        ([], "k1"),
        ({"": KEY_1}, ""),
        ({"k:1": KEY_1}, "k:1"),
        ({"k 1": KEY_1}, "k 1"),
        ({"k1\n": KEY_1}, "k1\n"),
        ({"k/1": KEY_1}, "k/1"),
        ({123: KEY_1}, "k1"),
        ({"k1": b""}, "k1"),
        ({"k1": b"x" * 16}, "k1"),
        ({"k1": b"x" * 31}, "k1"),
        ({"k1": b"x" * 33}, "k1"),
        ({"k1": bytearray(KEY_1)}, "k1"),
        ({"k1": "a" * 32}, "k1"),
        ({"k1": KEY_1}, "k2"),
        ({"k1": KEY_1}, ""),
    ],
)
def test_config_validation_rejects_invalid_inputs(
    keys: object, active_key_id: str
) -> None:
    with pytest.raises(SecretBoxConfigError):
        SecretBox(keys, active_key_id=active_key_id)  # type: ignore[arg-type]


def test_from_env_loads_padded_and_unpadded_keys() -> None:
    padded = _b64url(URLSAFE_KEY, unpadded=False)
    unpadded = _b64url(URLSAFE_KEY, unpadded=True)
    assert padded.endswith("=")
    assert not unpadded.endswith("=")
    assert "-" in padded and "_" in padded

    box_padded = SecretBox.from_env({"CERTGUARD_MASTER_KEY": padded})
    box_unpadded = SecretBox.from_env(
        {"CERTGUARD_MASTER_KEY": unpadded, "CERTGUARD_MASTER_KEY_ID": "prod.2026-01"}
    )

    assert box_padded.active_key_id == "k1"
    assert box_unpadded.active_key_id == "prod.2026-01"
    env_from_padded = box_padded.encrypt(b"secret")
    assert env_from_padded.startswith("k1:")
    assert box_padded.decrypt(env_from_padded) == b"secret"
    env_from_unpadded = box_unpadded.encrypt(b"secret")
    assert env_from_unpadded.startswith("prod.2026-01:")
    assert box_unpadded.decrypt(env_from_unpadded) == b"secret"


def test_from_env_uses_os_environ_when_env_is_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CERTGUARD_MASTER_KEY", _b64url(KEY_1))
    monkeypatch.setenv("CERTGUARD_MASTER_KEY_ID", "env-key")

    box = SecretBox.from_env()

    assert box.active_key_id == "env-key"
    assert box.decrypt(box.encrypt(b"from-os-env")) == b"from-os-env"


def test_from_env_explicit_empty_mapping_does_not_read_os_environ(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CERTGUARD_MASTER_KEY", _b64url(KEY_1))

    with pytest.raises(SecretBoxConfigError):
        SecretBox.from_env({})


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"CERTGUARD_MASTER_KEY": ""},
        {"CERTGUARD_MASTER_KEY": "not-valid-base64!secret"},
        {"CERTGUARD_MASTER_KEY": base64.b64encode(URLSAFE_KEY).decode("ascii")},
        {"CERTGUARD_MASTER_KEY": _b64url(KEY_1, unpadded=True) + "=="},
        {"CERTGUARD_MASTER_KEY": _b64url(b"x" * 16)},
        {"CERTGUARD_MASTER_KEY": _b64url(b"x" * 31)},
        {"CERTGUARD_MASTER_KEY": _b64url(b"x" * 33)},
        {"CERTGUARD_MASTER_KEY": _b64url(KEY_1), "CERTGUARD_MASTER_KEY_ID": ""},
        {"CERTGUARD_MASTER_KEY": _b64url(KEY_1), "CERTGUARD_MASTER_KEY_ID": "bad:id"},
        {"CERTGUARD_MASTER_KEY": _b64url(KEY_1), "CERTGUARD_MASTER_KEY_ID": "bad id"},
        {"CERTGUARD_MASTER_KEY": _b64url(KEY_1), "CERTGUARD_MASTER_KEY_ID": "bad\n"},
    ],
)
def test_from_env_rejects_invalid_values_without_leaking_secret(
    env: dict[str, str],
) -> None:
    with pytest.raises(SecretBoxConfigError) as exc_info:
        SecretBox.from_env(env)

    raw_key = env.get("CERTGUARD_MASTER_KEY")
    if raw_key:
        assert raw_key not in str(exc_info.value)


def test_from_env_rejects_non_canonical_unpadded_key_without_leaking() -> None:
    # 32 bytes -> 43 base64url chars with 2 unused trailing bits.
    valid = _b64url(KEY_1, unpadded=True)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    idx = alphabet.index(valid[-1])
    malleated = valid[:-1] + alphabet[idx ^ 1]

    with pytest.raises(SecretBoxConfigError) as exc_info:
        SecretBox.from_env({"CERTGUARD_MASTER_KEY": malleated})

    assert malleated not in str(exc_info.value)


def test_mutating_caller_keys_dict_does_not_affect_box() -> None:
    keys = {"k1": KEY_1}
    box = SecretBox(keys, active_key_id="k1")
    original_envelope = box.encrypt(b"persisted-secret")

    keys["k1"] = KEY_2
    keys["k2"] = KEY_2

    assert box.active_key_id == "k1"
    assert box.decrypt(original_envelope) == b"persisted-secret"
    assert repr(box) == "SecretBox(active_key_id='k1', key_ids=('k1',))"
    new_envelope = box.encrypt(b"still-k1")
    assert new_envelope.startswith("k1:")
    assert box.decrypt(new_envelope) == b"still-k1"

    del keys["k1"]
    assert box.decrypt(original_envelope) == b"persisted-secret"


def test_active_key_id_is_read_only() -> None:
    box = SecretBox({"k1": KEY_1}, active_key_id="k1")

    with pytest.raises(AttributeError):
        box.active_key_id = "k2"  # type: ignore[misc]


def test_repr_and_errors_do_not_leak_plaintext_or_key_material() -> None:
    secret_key = b"S" * 32
    secret_key_b64 = _b64url(secret_key)
    secret_key_hex = secret_key.hex()
    plaintext = b"super-secret-plaintext-token"
    box = SecretBox({"k1": secret_key, "k2": KEY_2}, active_key_id="k1")

    rendered = repr(box)
    assert rendered == "SecretBox(active_key_id='k1', key_ids=('k1', 'k2'))"
    for sensitive in (
        secret_key.decode("ascii"),
        secret_key_b64,
        secret_key_b64.rstrip("="),
        secret_key_hex,
        KEY_2.hex(),
    ):
        assert sensitive not in rendered

    envelope = box.encrypt(plaintext, context=b"ctx-a")
    with pytest.raises(DecryptionError) as decrypt_exc:
        box.decrypt(envelope, context=b"ctx-b")
    for sensitive in (
        plaintext.decode("ascii"),
        secret_key.decode("ascii"),
        secret_key_b64,
        secret_key_hex,
    ):
        assert sensitive not in str(decrypt_exc.value)

    other_box = SecretBox({"k9": KEY_2}, active_key_id="k9")
    other_envelope = other_box.encrypt(plaintext)
    with pytest.raises(UnknownKeyIdError) as unknown_exc:
        box.decrypt(other_envelope)
    for sensitive in (
        plaintext.decode("ascii"),
        KEY_2.hex(),
        _b64url(KEY_2),
    ):
        assert sensitive not in str(unknown_exc.value)
