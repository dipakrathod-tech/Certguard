from __future__ import annotations


class ProtocolError(Exception):
    """Base error for controller/agent protocol failures."""


class UnsupportedProtocolVersionError(ProtocolError):
    """Raised when a message carries an unsupported protocol_version."""


class ProtocolValidationError(ProtocolError):
    """Raised when a protocol payload fails JSON decoding or schema validation."""
