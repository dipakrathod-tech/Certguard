from __future__ import annotations

from certguard.agent.adapters.base import (
    AdapterResult,
    ServiceAdapter,
    UnknownAdapterError,
    resolve_adapter,
)
from certguard.agent.adapters.nginx import NginxAdapter

__all__ = [
    "AdapterResult",
    "NginxAdapter",
    "ServiceAdapter",
    "UnknownAdapterError",
    "resolve_adapter",
]
