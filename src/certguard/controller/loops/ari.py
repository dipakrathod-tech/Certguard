from __future__ import annotations

import asyncio
import math
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import select

from certguard.controller.acme.ari import (
    AriClient,
    AriError,
    choose_renewal_time,
)
from certguard.controller.db.models import (
    AuditLog,
    CertificateRequest,
    IssuedCert,
    Order,
    ServerCertificateInstance,
    utc_now,
)
from certguard.controller.db.store import Store
from certguard.controller.notify import FailureAlertCallback

_AUDIT_ACTOR = "controller:ari_loop"


@dataclass(frozen=True, slots=True)
class AriTickSummary:
    polled: int = 0
    renewals_triggered: int = 0
    failed: int = 0


@dataclass(frozen=True, slots=True)
class _LatestCertSnapshot:
    cert_row_id: str
    instance_id: str
    agent_id: str
    cert_id: str
    request_generation: int
    desired_generation: int
    ari_next_check_at: datetime | None
    ari_window_start: datetime | None
    ari_window_end: datetime | None


def _ensure_utc(value: datetime, *, label: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{label} must be a timezone-aware datetime")
    return value.astimezone(UTC)


def _validate_interval(value: float, *, label: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError(f"{label} must be a non-negative finite number")
    return float(value)


async def _wait_for_wakeup(
    wake_event: asyncio.Event,
    stop_event: asyncio.Event | None,
    timeout: float,
) -> None:
    waiters: list[asyncio.Task[bool]] = [asyncio.create_task(wake_event.wait())]
    if stop_event is not None:
        waiters.append(asyncio.create_task(stop_event.wait()))
    try:
        await asyncio.wait(
            waiters,
            timeout=timeout,
            return_when=asyncio.FIRST_COMPLETED,
        )
    finally:
        for task in waiters:
            if not task.done():
                task.cancel()
        await asyncio.gather(*waiters, return_exceptions=True)


class AriLoop:
    """Polls RFC 9773 ARI windows and idempotently promotes desired_generation."""

    def __init__(
        self,
        store: Store,
        ari_client: AriClient,
        directory_url: str,
        *,
        error_backoff: timedelta = timedelta(hours=1),
        poll_interval_seconds: float = 60.0,
        clock: Callable[[], datetime] | None = None,
        rng: random.Random | None = None,
        on_state_change: Callable[[str], Awaitable[None]] | None = None,
        on_failure: FailureAlertCallback | None = None,
    ) -> None:
        if not directory_url or not directory_url.strip():
            raise ValueError("directory_url must not be empty")
        if not isinstance(error_backoff, timedelta) or error_backoff <= timedelta(0):
            raise ValueError("error_backoff must be a positive timedelta")

        self._store = store
        self._ari_client = ari_client
        self._directory_url = directory_url
        self._error_backoff = error_backoff
        self._poll_interval_seconds = _validate_interval(
            poll_interval_seconds, label="poll_interval_seconds"
        )
        self._clock: Callable[[], datetime] = clock if clock is not None else utc_now
        self._rng = rng
        self._on_state_change = on_state_change
        self._on_failure = on_failure
        self._wake_event = asyncio.Event()
        self._selected_times: dict[tuple[str, datetime, datetime], datetime] = {}

    def wake(self) -> None:
        self._wake_event.set()

    def _now(self) -> datetime:
        return _ensure_utc(self._clock(), label="clock()")

    async def run(self, stop_event: asyncio.Event | None = None) -> None:
        while stop_event is None or not stop_event.is_set():
            self._wake_event.clear()
            await self.run_once()
            if stop_event is not None and stop_event.is_set():
                break
            if self._wake_event.is_set():
                continue
            await _wait_for_wakeup(
                self._wake_event,
                stop_event,
                self._poll_interval_seconds,
            )

    async def run_once(self) -> AriTickSummary:
        now = self._now()
        snapshots = await self._load_latest_certs()
        active_cert_ids = {snap.cert_id for snap in snapshots}
        self._selected_times = {
            key: value
            for key, value in self._selected_times.items()
            if key[0] in active_cert_ids
        }

        polled = 0
        renewals_triggered = 0
        failed = 0
        updated_snapshots: list[_LatestCertSnapshot] = []

        # Pass 1: poll due latest certificates outside Store.write().
        for snap in snapshots:
            if snap.ari_next_check_at is not None and now < snap.ari_next_check_at:
                updated_snapshots.append(snap)
                continue

            try:
                info = await self._ari_client.get_renewal_info(
                    self._directory_url, snap.cert_id
                )
            except AriError as exc:
                next_check = now + self._error_backoff
                async with self._store.write() as session:
                    cert = await session.get(IssuedCert, snap.cert_row_id)
                    if cert is not None:
                        cert.ari_next_check_at = next_check
                    session.add(
                        AuditLog(
                            id=uuid4().hex,
                            actor=_AUDIT_ACTOR,
                            entity_type="issued_cert",
                            entity_id=snap.cert_row_id,
                            event_type="ari_poll_failed",
                            detail_json={
                                "instance_id": snap.instance_id,
                                "cert_id": snap.cert_id,
                                "error": str(exc),
                                "next_check_at": next_check.isoformat(),
                            },
                            created_at=now,
                        )
                    )
                if self._on_failure is not None:
                    await self._on_failure(
                        "ari_poll_failed",
                        f"ARI poll failed for {snap.cert_id}: {exc}",
                        {
                            "instance_id": snap.instance_id,
                            "cert_id": snap.cert_id,
                            "error": str(exc),
                            "next_check_at": next_check.isoformat(),
                        },
                    )
                failed += 1
                updated_snapshots.append(
                    replace(snap, ari_next_check_at=next_check)
                )
                continue

            async with self._store.write() as session:
                cert = await session.get(IssuedCert, snap.cert_row_id)
                if cert is not None:
                    cert.ari_window_start = info.window_start
                    cert.ari_window_end = info.window_end
                    cert.ari_retry_after = info.retry_after_at
                    cert.ari_next_check_at = info.retry_after_at
                    cert.ari_explanation_url = info.explanation_url
                session.add(
                    AuditLog(
                        id=uuid4().hex,
                        actor=_AUDIT_ACTOR,
                        entity_type="issued_cert",
                        entity_id=snap.cert_row_id,
                        event_type="ari_poll_succeeded",
                        detail_json={
                            "instance_id": snap.instance_id,
                            "cert_id": snap.cert_id,
                            "window_start": info.window_start.isoformat(),
                            "window_end": info.window_end.isoformat(),
                            "retry_after_at": info.retry_after_at.isoformat(),
                            "selected_renewal_at": info.selected_renewal_at.isoformat(),
                            "explanation_url": info.explanation_url,
                        },
                        created_at=now,
                    )
                )

            cache_key = (snap.cert_id, info.window_start, info.window_end)
            self._selected_times[cache_key] = info.selected_renewal_at
            polled += 1
            updated_snapshots.append(
                replace(
                    snap,
                    ari_next_check_at=info.retry_after_at,
                    ari_window_start=info.window_start,
                    ari_window_end=info.window_end,
                )
            )

        # Pass 2: idempotently promote desired_generation once inside selected window.
        agents_to_notify: list[str] = []
        for snap in updated_snapshots:
            if snap.ari_window_start is None or snap.ari_window_end is None:
                continue

            if now >= snap.ari_window_end:
                selected_at = snap.ari_window_end
            else:
                cache_key = (snap.cert_id, snap.ari_window_start, snap.ari_window_end)
                cached = self._selected_times.get(cache_key)
                if cached is None:
                    effective_start = max(now, snap.ari_window_start)
                    cached = choose_renewal_time(
                        effective_start,
                        snap.ari_window_end,
                        rng=self._rng,
                    )
                    self._selected_times[cache_key] = cached
                selected_at = cached

            if now < selected_at:
                continue

            triggered_agent_id: str | None = None
            async with self._store.write() as session:
                instance = await session.get(
                    ServerCertificateInstance, snap.instance_id
                )
                if instance is None:
                    continue
                latest = (
                    await session.execute(
                        select(IssuedCert)
                        .join(Order, IssuedCert.order_id == Order.id)
                        .join(
                            CertificateRequest,
                            Order.request_id == CertificateRequest.id,
                        )
                        .where(IssuedCert.instance_id == instance.id)
                        .order_by(
                            CertificateRequest.generation.desc(),
                            IssuedCert.created_at.desc(),
                            IssuedCert.id.desc(),
                        )
                        .limit(1)
                    )
                ).scalar_one_or_none()
                if latest is None or latest.id != snap.cert_row_id:
                    continue
                order = await session.get(Order, latest.order_id)
                req = (
                    await session.get(CertificateRequest, order.request_id)
                    if order is not None
                    else None
                )
                if req is None or req.generation != instance.desired_generation:
                    continue

                previous_generation = instance.desired_generation
                instance.desired_generation = previous_generation + 1
                session.add(
                    AuditLog(
                        id=uuid4().hex,
                        actor=_AUDIT_ACTOR,
                        entity_type="server_certificate_instance",
                        entity_id=instance.id,
                        event_type="ari_renewal_triggered",
                        detail_json={
                            "cert_id": latest.cert_id,
                            "previous_generation": previous_generation,
                            "new_generation": instance.desired_generation,
                            "window_start": snap.ari_window_start.isoformat(),
                            "window_end": snap.ari_window_end.isoformat(),
                            "selected_renewal_at": selected_at.isoformat(),
                        },
                        created_at=now,
                    )
                )
                triggered_agent_id = instance.agent_id

            if triggered_agent_id is not None:
                renewals_triggered += 1
                agents_to_notify.append(triggered_agent_id)

        if self._on_state_change is not None:
            for agent_id in dict.fromkeys(agents_to_notify):
                await self._on_state_change(agent_id)

        return AriTickSummary(
            polled=polled,
            renewals_triggered=renewals_triggered,
            failed=failed,
        )

    async def _load_latest_certs(self) -> list[_LatestCertSnapshot]:
        snapshots: list[_LatestCertSnapshot] = []
        async with self._store.read() as session:
            instances = list(
                (
                    await session.execute(
                        select(ServerCertificateInstance).order_by(
                            ServerCertificateInstance.id.asc()
                        )
                    )
                )
                .scalars()
                .all()
            )
            for instance in instances:
                row = (
                    await session.execute(
                        select(IssuedCert, CertificateRequest.generation)
                        .join(Order, IssuedCert.order_id == Order.id)
                        .join(
                            CertificateRequest,
                            Order.request_id == CertificateRequest.id,
                        )
                        .where(IssuedCert.instance_id == instance.id)
                        .order_by(
                            CertificateRequest.generation.desc(),
                            IssuedCert.created_at.desc(),
                            IssuedCert.id.desc(),
                        )
                        .limit(1)
                    )
                ).first()
                if row is None:
                    continue
                cert, req_generation = row
                snapshots.append(
                    _LatestCertSnapshot(
                        cert_row_id=cert.id,
                        instance_id=instance.id,
                        agent_id=instance.agent_id,
                        cert_id=cert.cert_id,
                        request_generation=req_generation,
                        desired_generation=instance.desired_generation,
                        ari_next_check_at=cert.ari_next_check_at,
                        ari_window_start=cert.ari_window_start,
                        ari_window_end=cert.ari_window_end,
                    )
                )
        return snapshots
