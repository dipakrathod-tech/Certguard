from __future__ import annotations

import asyncio
import logging
import ssl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastapi import FastAPI
from uvicorn.protocols.http.h11_impl import H11Protocol
from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol

from certguard.controller.acme.ari import AriClient
from certguard.controller.acme.provider import ACMEProvider
from certguard.controller.agents.hub import AgentHub
from certguard.controller.api.agents import router as agents_router
from certguard.controller.config import (
    ControllerConfig,
    build_controller_ssl_context,
    load_or_create_agent_ca,
)
from certguard.controller.crypto import AgentCA, SecretBox
from certguard.controller.db.store import Store
from certguard.controller.dns.solver import ChallengeSolver
from certguard.controller.loops.ari import AriLoop
from certguard.controller.loops.issuance import IssuanceLoop

logger = logging.getLogger(__name__)


def _inject_tls_peer_cert(
    transport: asyncio.BaseTransport | None,
    scope: Any,
) -> None:
    if transport is None:
        return
    ssl_obj = transport.get_extra_info("ssl_object")
    if ssl_obj is None:
        return
    der_cert = ssl_obj.getpeercert(binary_form=True)
    extensions = scope.setdefault("extensions", {})
    tls_ext = dict(extensions.get("tls", {}))
    tls_ext["client_cert_chain"] = (
        [der_cert] if isinstance(der_cert, bytes) and der_cert else []
    )
    extensions["tls"] = tls_ext


class MtlsH11Protocol(H11Protocol):
    """Uvicorn HTTP/1.1 protocol injecting the peer mTLS leaf DER cert into scope."""

    def __init__(
        self,
        config: uvicorn.Config,
        server_state: Any,
        app_state: dict[str, Any],
        _loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        super().__init__(config, server_state, app_state, _loop)
        inner_app = self.app

        async def _wrapped_app(scope: Any, receive: Any, send: Any) -> Any:
            if scope["type"] == "http":
                _inject_tls_peer_cert(self.transport, scope)
            return await inner_app(scope, receive, send)

        self.app = _wrapped_app


class MtlsWebSocketsSansIOProtocol(WebSocketsSansIOProtocol):
    """Uvicorn WebSocket protocol injecting the peer mTLS leaf DER cert into scope."""

    async def run_asgi(self) -> None:
        _inject_tls_peer_cert(self.transport, self.scope)
        await super().run_asgi()


def create_app(
    config: ControllerConfig,
    *,
    store: Store | None = None,
    agent_ca: AgentCA | None = None,
    secret_box: SecretBox | None = None,
    acme: ACMEProvider | None = None,
    solver: ChallengeSolver | None = None,
    ari_client: AriClient | None = None,
    hub: AgentHub | None = None,
    caa_resolver: Any = None,
    issuance_poll_interval_seconds: float = 5.0,
    ari_poll_interval_seconds: float = 60.0,
) -> FastAPI:
    """Create the FastAPI controller app with Store, AgentHub, and background loops."""
    owns_store = store is None
    active_store = store if store is not None else Store(config.database_url)
    if agent_ca is not None:
        active_ca = agent_ca
    else:
        box = secret_box if secret_box is not None else SecretBox.from_env()
        active_ca = load_or_create_agent_ca(config, box)

    issuance_loop: IssuanceLoop | None = None
    ari_loop: AriLoop | None = None

    def _wake_issuance() -> asyncio.Future[None] | None:
        if issuance_loop is not None:
            issuance_loop.wake()
        return None

    async def _on_csr_accepted() -> None:
        _wake_issuance()

    active_hub = (
        hub
        if hub is not None
        else AgentHub(
            active_store,
            on_csr_accepted=_on_csr_accepted,
            revocation_sweep_seconds=config.revocation_sweep_seconds,
            heartbeat_persist_seconds=config.heartbeat_persist_seconds,
            max_message_bytes=config.max_ws_message_bytes,
        )
    )

    notify_tasks: set[asyncio.Task[None]] = set()

    async def _schedule_notify(agent_id: str) -> None:
        task = asyncio.create_task(_notify_and_ignore(active_hub, agent_id))
        notify_tasks.add(task)
        task.add_done_callback(notify_tasks.discard)

    if acme is not None and solver is not None:
        issuance_loop = IssuanceLoop(
            active_store,
            acme,
            solver,
            ca_domain=config.ca_domain,
            caa_resolver=caa_resolver,
            poll_interval_seconds=issuance_poll_interval_seconds,
            on_state_change=_schedule_notify,
        )

    if ari_client is not None and config.acme_directory_url is not None:
        ari_loop = AriLoop(
            active_store,
            ari_client,
            config.acme_directory_url,
            poll_interval_seconds=ari_poll_interval_seconds,
            on_state_change=_schedule_notify,
        )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        stop_event = asyncio.Event()
        tasks: list[asyncio.Task[None]] = [
            asyncio.create_task(active_hub.run_revocation_sweep(stop_event))
        ]
        if issuance_loop is not None:
            tasks.append(asyncio.create_task(issuance_loop.run(stop_event)))
        if ari_loop is not None:
            tasks.append(asyncio.create_task(ari_loop.run(stop_event)))
        try:
            yield
        finally:
            stop_event.set()
            await active_hub.close_all()
            for task in tasks:
                task.cancel()
            for task in list(notify_tasks):
                task.cancel()
            for task in list(notify_tasks):
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                except Exception:
                    logger.exception("notify task failed during shutdown")
            for task in tasks:
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                except Exception:
                    logger.exception("background controller task failed during shutdown")
            if owns_store:
                await active_store.dispose()

    app = FastAPI(title="Certguard Controller", lifespan=_lifespan)
    app.state.config = config
    app.state.store = active_store
    app.state.agent_ca = active_ca
    app.state.hub = active_hub
    app.state.issuance_loop = issuance_loop
    app.state.ari_loop = ari_loop
    app.include_router(agents_router)
    return app


async def _notify_and_ignore(hub: AgentHub, agent_id: str) -> None:
    try:
        await hub.notify_agent(agent_id)
    except Exception:
        logger.exception("failed to push DesiredAgentState to agent %s", agent_id)


class _PrebuiltSslUvicornConfig(uvicorn.Config):
    def __init__(self, *args: Any, ssl_context: ssl.SSLContext, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._prebuilt_ssl_context = ssl_context

    def load(self) -> None:
        super().load()
        self.ssl = self._prebuilt_ssl_context


def build_uvicorn_server(
    app: FastAPI,
    config: ControllerConfig,
    *,
    port_override: int | None = None,
) -> uvicorn.Server:
    """Build a uvicorn Server configured with mTLS peer-cert extraction."""
    if config.tls_cert_path is None or config.tls_key_path is None:
        raise ValueError("tls_cert_path and tls_key_path are required for TLS server startup")
    agent_ca: AgentCA = app.state.agent_ca
    ssl_ctx = build_controller_ssl_context(
        tls_cert_path=config.tls_cert_path,
        tls_key_path=config.tls_key_path,
        agent_ca_cert_pem=agent_ca.export_ca_cert_pem(),
    )
    uv_config = _PrebuiltSslUvicornConfig(
        app,
        ssl_context=ssl_ctx,
        host=config.host,
        port=config.port if port_override is None else port_override,
        http=MtlsH11Protocol,
        ws=MtlsWebSocketsSansIOProtocol,
        log_level="warning",
    )
    return uvicorn.Server(uv_config)
