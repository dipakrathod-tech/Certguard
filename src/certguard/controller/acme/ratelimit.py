from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import uuid4

from sqlalchemy import delete, select
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from certguard.controller.db.models import RateLimitBucket, utc_now

DEFAULT_MAX_CERTIFICATES: Final[int] = 5
DEFAULT_WINDOW: Final[timedelta] = timedelta(days=7)


class RateLimitExceededError(Exception):
    """Raised when a non-exempt issuance request exceeds the local rate limit."""

    def __init__(
        self,
        *,
        identifiers_hash: str,
        ca_environment: str,
        used_count: int,
        limit: int,
        window: timedelta,
        retry_after_at: datetime | None,
    ) -> None:
        self.identifiers_hash = identifiers_hash
        self.ca_environment = ca_environment
        self.used_count = used_count
        self.limit = limit
        self.window = window
        self.retry_after_at = retry_after_at
        super().__init__(
            f"rate limit exceeded for {ca_environment} ({used_count}/{limit} in {window}); "
            f"retry after {retry_after_at.isoformat() if retry_after_at is not None else 'unknown'}"
        )


def normalize_identifiers(identifiers: Sequence[str]) -> tuple[str, ...]:
    """Normalize, deduplicate, and sort ACME identifiers."""
    if isinstance(identifiers, (str, bytes)) or not identifiers:
        raise ValueError("identifiers must be a non-empty sequence of strings")

    normalized: set[str] = set()
    for item in identifiers:
        if not isinstance(item, str):
            raise ValueError("each identifier must be a string")  # noqa: TRY004
        cleaned = item.strip().rstrip(".").lower()
        if not cleaned:
            raise ValueError("identifier must not be empty")
        normalized.add(cleaned)

    return tuple(sorted(normalized))


def compute_identifiers_hash(identifiers: Sequence[str]) -> str:
    """Compute the SHA-256 hex digest of normalized identifiers."""
    normalized = normalize_identifiers(identifiers)
    payload = json.dumps(list(normalized), separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _normalize_utc(value: datetime | None) -> datetime:
    if value is None:
        return utc_now()
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("now must be a timezone-aware datetime")
    return value.astimezone(UTC)


class RateLimitGate:
    """Transactional issuance reservation gate backed by RateLimitBucket rows."""

    def __init__(
        self,
        *,
        max_certificates: int = DEFAULT_MAX_CERTIFICATES,
        window: timedelta = DEFAULT_WINDOW,
    ) -> None:
        if (
            isinstance(max_certificates, bool)
            or not isinstance(max_certificates, int)
            or max_certificates <= 0
        ):
            raise ValueError("max_certificates must be a positive integer")
        if not isinstance(window, timedelta) or window <= timedelta(0):
            raise ValueError("window must be a positive timedelta")

        self._max_certificates = max_certificates
        self._window = window

    async def check_and_reserve(
        self,
        session: AsyncSession,
        identifiers: Sequence[str],
        ca_environment: str,
        is_ari_replace: bool,
        *,
        operator_override: bool = False,
        request_id: str | None = None,
        replaces_cert_id: str | None = None,
        now: datetime | None = None,
    ) -> RateLimitBucket:
        """Check local issuance quota and insert a reservation row inside Store.write()."""
        if not isinstance(ca_environment, str) or not ca_environment.strip():
            raise ValueError("ca_environment must not be empty")
        if request_id is not None and (
            not isinstance(request_id, str) or not request_id.strip()
        ):
            raise ValueError("request_id must not be empty")
        if replaces_cert_id is not None and (
            not isinstance(replaces_cert_id, str) or not replaces_cert_id.strip()
        ):
            raise ValueError("replaces_cert_id must not be empty")

        check_time = _normalize_utc(now)
        identifiers_hash = compute_identifiers_hash(identifiers)
        cutoff = check_time - self._window

        if request_id is not None:
            existing = (
                await session.execute(
                    select(RateLimitBucket)
                    .where(
                        RateLimitBucket.request_id == request_id,
                        RateLimitBucket.order_id.is_(None),
                    )
                    .order_by(
                        RateLimitBucket.issued_at.desc(),
                        RateLimitBucket.id.desc(),
                    )
                    .limit(1)
                )
            ).scalar_one_or_none()
            if existing is not None:
                if (
                    existing.ari_exempt == is_ari_replace
                    and existing.identifiers_hash == identifiers_hash
                    and existing.ca_environment == ca_environment
                    and existing.issued_at > cutoff
                ):
                    existing.replaces_cert_id = replaces_cert_id
                    existing.operator_override = (
                        operator_override or existing.operator_override
                    )
                    await session.flush()
                    return existing
                await session.execute(
                    delete(RateLimitBucket).where(
                        RateLimitBucket.id == existing.id,
                        RateLimitBucket.order_id.is_(None),
                    )
                )
                await session.flush()

        result = await session.execute(
            select(RateLimitBucket)
            .where(
                RateLimitBucket.identifiers_hash == identifiers_hash,
                RateLimitBucket.ca_environment == ca_environment,
                RateLimitBucket.issued_at > cutoff,
                RateLimitBucket.ari_exempt.is_(False),
            )
            .order_by(RateLimitBucket.issued_at.asc())
        )
        active = list(result.scalars().all())

        if (
            len(active) >= self._max_certificates
            and not is_ari_replace
            and not operator_override
        ):
            retry_index = len(active) - self._max_certificates
            raise RateLimitExceededError(
                identifiers_hash=identifiers_hash,
                ca_environment=ca_environment,
                used_count=len(active),
                limit=self._max_certificates,
                window=self._window,
                retry_after_at=active[retry_index].issued_at + self._window,
            )

        bucket = RateLimitBucket(
            id=uuid4().hex,
            identifiers_hash=identifiers_hash,
            ca_environment=ca_environment,
            issued_at=check_time,
            order_id=None,
            request_id=request_id,
            replaces_cert_id=replaces_cert_id,
            ari_exempt=is_ari_replace,
            operator_override=operator_override,
        )
        session.add(bucket)
        await session.flush()
        return bucket

    async def attach_order(
        self,
        session: AsyncSession,
        bucket_id: str,
        order_id: str,
    ) -> None:
        """Link a persisted Order ID to a rate-limit reservation bucket."""
        if not isinstance(bucket_id, str) or not bucket_id.strip():
            raise ValueError("bucket_id must not be empty")
        if not isinstance(order_id, str) or not order_id.strip():
            raise ValueError("order_id must not be empty")

        bucket = await session.get(RateLimitBucket, bucket_id)
        if bucket is None:
            raise LookupError(f"rate limit bucket not found: {bucket_id}")
        if bucket.order_id is not None and bucket.order_id != order_id:
            raise ValueError(
                f"rate limit bucket {bucket_id} is already attached to order {bucket.order_id}"
            )
        bucket.order_id = order_id
        await session.flush()

    async def release_reservation(
        self,
        session: AsyncSession,
        bucket_id: str,
    ) -> bool:
        """Delete a reservation bucket only if no order has been attached."""
        result = await session.execute(
            delete(RateLimitBucket).where(
                RateLimitBucket.id == bucket_id,
                RateLimitBucket.order_id.is_(None),
            )
        )
        await session.flush()
        return isinstance(result, CursorResult) and (result.rowcount or 0) > 0
