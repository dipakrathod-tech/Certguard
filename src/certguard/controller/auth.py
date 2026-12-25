from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, Request, status

SESSION_COOKIE_NAME = "__Host-certguard_session"
MAX_ACTIVE_SESSIONS = 64


class OperatorAuthService:
    """In-memory opaque session authentication backed by a shared admin token."""

    def __init__(
        self,
        admin_token: str | None,
        *,
        session_ttl_seconds: int = 43200,
        max_sessions: int = MAX_ACTIVE_SESSIONS,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if isinstance(max_sessions, bool) or max_sessions < 1:
            raise ValueError("max_sessions must be >= 1")
        self._admin_token = admin_token
        self._ttl = timedelta(seconds=session_ttl_seconds)
        self._max_sessions = max_sessions
        self._clock = clock if clock is not None else (lambda: datetime.now(UTC))
        self._sessions: dict[str, datetime] = {}

    @property
    def enabled(self) -> bool:
        return self._admin_token is not None

    @property
    def session_ttl_seconds(self) -> int:
        return int(self._ttl.total_seconds())

    @staticmethod
    def _hash_session(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def _prune_expired(self, now: datetime) -> None:
        expired = [key for key, expires_at in self._sessions.items() if expires_at <= now]
        for key in expired:
            del self._sessions[key]

    def verify_admin_token(self, submitted: str) -> bool:
        if self._admin_token is None:
            return False
        return hmac.compare_digest(
            submitted.encode("utf-8"),
            self._admin_token.encode("utf-8"),
        )

    def create_session(self) -> str:
        if self._admin_token is None:
            raise RuntimeError("operator authentication is disabled")
        now = self._clock()
        self._prune_expired(now)
        while len(self._sessions) >= self._max_sessions:
            earliest_key = min(self._sessions, key=lambda key: self._sessions[key])
            del self._sessions[earliest_key]
        raw_token = secrets.token_urlsafe(32)
        self._sessions[self._hash_session(raw_token)] = now + self._ttl
        return raw_token

    def is_authenticated(self, raw_session_token: str | None) -> bool:
        if self._admin_token is None:
            return True
        if not raw_session_token:
            return False
        now = self._clock()
        self._prune_expired(now)
        expires_at = self._sessions.get(self._hash_session(raw_session_token))
        return expires_at is not None and expires_at > now

    def revoke_session(self, raw_session_token: str | None) -> None:
        if not raw_session_token:
            return
        self._sessions.pop(self._hash_session(raw_session_token), None)


async def require_operator_session(request: Request) -> None:
    """FastAPI dependency enforcing an active operator session when auth is enabled."""
    auth_service: OperatorAuthService = request.app.state.auth_service
    if not auth_service.enabled:
        return
    cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
    if not auth_service.is_authenticated(cookie_val):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="authentication required",
        )
