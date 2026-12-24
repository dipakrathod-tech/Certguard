from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from contextvars import ContextVar
from pathlib import Path
from types import TracebackType
from typing import Any, Self

from sqlalchemy import event
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

# Tracks which Store instances already hold a write transaction in this context
# so nested Store.write() fails loudly instead of deadlocking on _write_lock.
_ACTIVE_WRITE_STORES: ContextVar[frozenset[int]] = ContextVar(
    "certguard_active_write_stores",
    default=frozenset(),
)

_BEGIN_MODE_OPTION = "sqlite_begin_mode"


class Store:
    """Async SQLAlchemy store with WAL, BEGIN IMMEDIATE writes, and backups on SQLite."""

    def __init__(
        self,
        database_url: str,
        *,
        busy_timeout_ms: int = 5000,
        echo: bool = False,
    ) -> None:
        if not database_url or not database_url.strip():
            raise ValueError("database_url must not be empty")
        if (
            isinstance(busy_timeout_ms, bool)
            or not isinstance(busy_timeout_ms, int)
            or busy_timeout_ms < 0
        ):
            raise ValueError("busy_timeout_ms must be a non-negative integer")

        parsed_url = make_url(database_url)
        self._is_sqlite = parsed_url.get_backend_name() == "sqlite"
        self._store_id = id(self)
        self._write_lock = asyncio.Lock()
        self._engine: AsyncEngine = create_async_engine(database_url, echo=echo)

        if self._is_sqlite:
            self._configure_sqlite(busy_timeout_ms)
            write_bind: Any = self._engine.execution_options(
                **{_BEGIN_MODE_OPTION: "IMMEDIATE"}
            )
        else:
            write_bind = self._engine

        self._read_session_factory = async_sessionmaker(
            bind=self._engine,
            expire_on_commit=False,
        )
        self._write_session_factory = async_sessionmaker(
            bind=write_bind,
            expire_on_commit=False,
        )

    def _configure_sqlite(self, busy_timeout_ms: int) -> None:
        sync_engine = self._engine.sync_engine

        @event.listens_for(sync_engine, "connect")
        def _on_connect(dbapi_connection: Any, _connection_record: Any) -> None:
            # Disable pysqlite implicit transactions so BEGIN / BEGIN IMMEDIATE are explicit.
            dbapi_connection.isolation_level = None
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute(f"PRAGMA busy_timeout = {busy_timeout_ms}")
                cursor.execute("PRAGMA journal_mode = WAL")
                cursor.execute("PRAGMA synchronous = NORMAL")
                cursor.execute("PRAGMA foreign_keys = ON")
            finally:
                cursor.close()

        @event.listens_for(sync_engine, "begin")
        def _on_begin(conn: Connection) -> None:
            options = conn.get_execution_options()
            if options.get("isolation_level") == "AUTOCOMMIT":
                return
            if options.get(_BEGIN_MODE_OPTION) == "IMMEDIATE":
                conn.exec_driver_sql("BEGIN IMMEDIATE")
            else:
                conn.exec_driver_sql("BEGIN")

    @asynccontextmanager
    async def write(self) -> AsyncIterator[AsyncSession]:
        active = _ACTIVE_WRITE_STORES.get()
        if self._store_id in active:
            raise RuntimeError("nested Store.write() is not allowed")

        if self._is_sqlite:
            async with self._write_lock:
                token = _ACTIVE_WRITE_STORES.set(_ACTIVE_WRITE_STORES.get() | {self._store_id})
                try:
                    async with self._write_session_factory() as session, session.begin():
                        yield session
                finally:
                    _ACTIVE_WRITE_STORES.reset(token)
        else:
            token = _ACTIVE_WRITE_STORES.set(active | {self._store_id})
            try:
                async with self._write_session_factory() as session, session.begin():
                    yield session
            finally:
                _ACTIVE_WRITE_STORES.reset(token)

    @asynccontextmanager
    async def read(self) -> AsyncIterator[AsyncSession]:
        async with self._read_session_factory() as session, session.begin():
            yield session

    async def backup(self, destination: Path) -> None:
        if not self._is_sqlite:
            raise NotImplementedError("Store.backup() is only supported for SQLite databases")

        target = destination.expanduser().resolve()
        escaped = str(target).replace("'", "''")

        async with self._write_lock:
            if target.exists() or target.is_symlink():
                raise FileExistsError(f"backup destination already exists: {target}")
            target.parent.mkdir(parents=True, exist_ok=True)
            async with self._engine.connect() as conn:
                autocommit_conn = await conn.execution_options(
                    isolation_level="AUTOCOMMIT"
                )
                await autocommit_conn.exec_driver_sql(f"VACUUM INTO '{escaped}'")

    async def dispose(self) -> None:
        await self._engine.dispose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        await self.dispose()
