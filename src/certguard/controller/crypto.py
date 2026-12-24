"""Authenticated encryption for controller secrets using versioned AES-256-GCM envelopes."""

from __future__ import annotations

import base64
import binascii
import os
import re
from collections.abc import Mapping
from typing import Self

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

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


__all__ = [
    "CryptoError",
    "DEFAULT_KEY_ID",
    "DecryptionError",
    "MASTER_KEY_ENV",
    "MASTER_KEY_ID_ENV",
    "SecretBox",
    "SecretBoxConfigError",
    "SecretBoxError",
    "UnknownKeyIdError",
]
