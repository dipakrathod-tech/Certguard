from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class AdapterResult:
    """Outcome and captured output of a typed adapter operation."""

    ok: bool
    exit_code: int | None
    stdout: str
    stderr: str

    def format_logs(self) -> str:
        parts = [part.strip() for part in (self.stdout, self.stderr) if part.strip()]
        return "\n".join(parts)


class UnknownAdapterError(LookupError):
    """Raised when a DeployDirective requests an unregistered adapter."""


class ServiceAdapter(Protocol):
    """Typed service adapter exposing only validate, reload, and optional key_group."""

    @property
    def name(self) -> str: ...

    @property
    def key_group(self) -> str | None: ...

    async def validate(self) -> AdapterResult: ...

    async def reload(self) -> AdapterResult: ...


def resolve_adapter(
    name: str,
    adapters: Mapping[str, ServiceAdapter],
) -> ServiceAdapter:
    adapter = adapters.get(name)
    if adapter is None:
        raise UnknownAdapterError(f"unsupported adapter: {name!r}")
    return adapter
