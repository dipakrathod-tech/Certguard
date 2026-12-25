from __future__ import annotations

import asyncio
import logging
import ssl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from uvicorn.protocols.http.h11_impl import H11Protocol
from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol

from certguard.controller.acme.ari import AriClient
from certguard.controller.acme.provider import ACMEProvider
from certguard.controller.acme.rfc8555 import Rfc8555Client
from certguard.controller.agents.hub import AgentHub
from certguard.controller.api.agents import router as agents_router
from certguard.controller.api.auth import router as auth_router
from certguard.controller.api.dashboard import router as dashboard_router
from certguard.controller.api.providers import router as providers_router
from certguard.controller.auth import OperatorAuthService, require_operator_session
from certguard.controller.config import (
    ControllerConfig,
    build_acme_ssl_context,
    build_controller_ssl_context,
    load_or_create_acme_account,
    load_or_create_agent_ca,
    save_acme_account_metadata,
    validate_startup_auth_policy,
)
from certguard.controller.crypto import AgentCA, SecretBox
from certguard.controller.db.store import Store
from certguard.controller.dns.solver import ChallengeSolver
from certguard.controller.loops.ari import AriLoop
from certguard.controller.loops.issuance import IssuanceLoop
from certguard.controller.notify import WebhookNotifier, dispatch_failure_webhook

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
    notifier: WebhookNotifier | None = None,
    auth_service: OperatorAuthService | None = None,
    caa_resolver: Any = None,
    issuance_poll_interval_seconds: float = 5.0,
    ari_poll_interval_seconds: float = 60.0,
) -> FastAPI:
    """Create the FastAPI controller app with Store, AgentHub, and background loops."""
    owns_store = store is None
    active_store = store if store is not None else Store(config.database_url)
    active_secret_box: SecretBox | None = secret_box
    if agent_ca is not None:
        active_ca = agent_ca
    else:
        box = secret_box if secret_box is not None else SecretBox.from_env()
        active_secret_box = box
        active_ca = load_or_create_agent_ca(config, box)

    active_acme: ACMEProvider | None = acme
    active_ari_client: AriClient | None = ari_client
    owned_acme: Rfc8555Client | None = None
    owned_ari: AriClient | None = None
    if config.acme_directory_url is not None and (
        active_acme is None or active_ari_client is None
    ):
        acme_ssl_ctx = build_acme_ssl_context(config)
        if active_acme is None:
            if active_secret_box is None:
                active_secret_box = SecretBox.from_env()
            persisted_acme = load_or_create_acme_account(config, active_secret_box)
            owned_acme = Rfc8555Client(
                config.acme_directory_url,
                persisted_acme.account_key_pem,
                account_url=persisted_acme.account_url,
                ssl_context=acme_ssl_ctx,
            )
            active_acme = owned_acme
        if active_ari_client is None:
            owned_ari = AriClient(ssl_context=acme_ssl_ctx)
            active_ari_client = owned_ari

    issuance_loop: IssuanceLoop | None = None
    ari_loop: AriLoop | None = None
    stop_event_ref: dict[str, asyncio.Event | None] = {"value": None}
    tasks: list[asyncio.Task[None]] = []
    app_ref: dict[str, FastAPI] = {}

    def _wake_issuance() -> asyncio.Future[None] | None:
        current_app = app_ref.get("app")
        current_loop = (
            getattr(current_app.state, "issuance_loop", None)
            if current_app is not None
            else issuance_loop
        )
        if current_loop is not None:
            current_loop.wake()
        return None

    async def _on_csr_accepted() -> None:
        _wake_issuance()

    async def _on_failure(
        event_type: str,
        summary: str,
        detail: dict[str, Any],
    ) -> None:
        current_app = app_ref.get("app")
        active_notifier: WebhookNotifier = (
            current_app.state.notifier
            if current_app is not None
            else (notifier if notifier is not None else WebhookNotifier())
        )
        try:
            await dispatch_failure_webhook(
                active_store,
                active_secret_box,
                active_notifier,
                event_type=event_type,
                summary=summary,
                detail=detail,
            )
        except Exception:
            logger.exception("failure webhook dispatch raised for %s", event_type)

    active_hub = (
        hub
        if hub is not None
        else AgentHub(
            active_store,
            on_csr_accepted=_on_csr_accepted,
            on_failure=_on_failure,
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

    if active_acme is not None and solver is not None:
        issuance_loop = IssuanceLoop(
            active_store,
            active_acme,
            solver,
            ca_domain=config.ca_domain,
            caa_resolver=caa_resolver,
            poll_interval_seconds=issuance_poll_interval_seconds,
            on_state_change=_schedule_notify,
            on_failure=_on_failure,
        )

    def _apply_solver(new_solver: ChallengeSolver | None) -> IssuanceLoop | None:
        current_app = app_ref["app"]
        current_app.state.solver = new_solver
        current_loop: IssuanceLoop | None = current_app.state.issuance_loop
        if current_loop is not None:
            current_loop.set_solver(new_solver)
            if new_solver is not None:
                current_loop.wake()
            return current_loop
        active_acme: ACMEProvider | None = getattr(current_app.state, "acme", None)
        if new_solver is None or active_acme is None:
            return None
        new_loop = IssuanceLoop(
            active_store,
            active_acme,
            new_solver,
            ca_domain=config.ca_domain,
            caa_resolver=getattr(current_app.state, "caa_resolver", None),
            poll_interval_seconds=issuance_poll_interval_seconds,
            on_state_change=_schedule_notify,
            on_failure=_on_failure,
        )
        current_app.state.issuance_loop = new_loop
        active_stop = stop_event_ref["value"]
        if active_stop is not None and not active_stop.is_set():
            tasks.append(asyncio.create_task(new_loop.run(active_stop)))
        return new_loop

    if active_ari_client is not None and config.acme_directory_url is not None:
        ari_loop = AriLoop(
            active_store,
            active_ari_client,
            config.acme_directory_url,
            poll_interval_seconds=ari_poll_interval_seconds,
            on_state_change=_schedule_notify,
            on_failure=_on_failure,
        )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        stop_event = asyncio.Event()
        tasks.clear()
        try:
            if owned_acme is not None and owned_acme.account_url is None:
                assert config.acme_directory_url is not None
                if not config.acme_tos_agreed:
                    raise RuntimeError(
                        "CERTGUARD_ACME_TOS_AGREED=1 is required to register a new ACME account"
                    )
                account = await owned_acme.create_account(
                    config.acme_contact_emails,
                    terms_of_service_agreed=True,
                )
                save_acme_account_metadata(
                    config,
                    directory_url=config.acme_directory_url,
                    account_url=account.account_url,
                )
                logger.info("registered ACME account for %s", config.acme_directory_url)
            if _app.state.solver is None and active_secret_box is not None:
                await _hydrate_persisted_solver(_app, active_store, active_secret_box)
            stop_event_ref["value"] = stop_event
            tasks.append(asyncio.create_task(active_hub.run_revocation_sweep(stop_event)))
            active_issuance_loop: IssuanceLoop | None = _app.state.issuance_loop
            if active_issuance_loop is not None:
                tasks.append(asyncio.create_task(active_issuance_loop.run(stop_event)))
            if ari_loop is not None:
                tasks.append(asyncio.create_task(ari_loop.run(stop_event)))
            yield
        finally:
            stop_event.set()
            stop_event_ref["value"] = None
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
            try:
                if owned_acme is not None:
                    await owned_acme.aclose()
            finally:
                try:
                    if owned_ari is not None:
                        await owned_ari.aclose()
                finally:
                    if owns_store:
                        await active_store.dispose()

    active_auth_service = (
        auth_service
        if auth_service is not None
        else OperatorAuthService(
            config.admin_token,
            session_ttl_seconds=config.session_ttl_seconds,
        )
    )
    app = FastAPI(title="Certguard Controller", lifespan=_lifespan)
    app_ref["app"] = app
    app.state.config = config
    app.state.store = active_store
    app.state.agent_ca = active_ca
    app.state.secret_box = active_secret_box
    app.state.hub = active_hub
    app.state.acme = active_acme
    app.state.ari_client = active_ari_client
    app.state.solver = solver
    app.state.caa_resolver = caa_resolver
    app.state.notifier = notifier if notifier is not None else WebhookNotifier()
    app.state.auth_service = active_auth_service
    app.state.issuance_loop = issuance_loop
    app.state.ari_loop = ari_loop
    app.state.apply_solver = _apply_solver
    app.include_router(agents_router)
    app.include_router(auth_router)
    app.include_router(dashboard_router, dependencies=[Depends(require_operator_session)])
    app.include_router(providers_router, dependencies=[Depends(require_operator_session)])
    _mount_web_dist(app, config.web_dist_dir)
    return app


class _ImmutableAssetFiles(StaticFiles):
    async def get_response(self, path: str, scope: Any) -> Response:
        response = await super().get_response(path, scope)
        if response.status_code == 200:
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response


def _mount_web_dist(app: FastAPI, web_dist_dir: Path | None) -> None:
    if web_dist_dir is None:
        return
    dist_root = web_dist_dir.resolve()
    index_path = dist_root / "index.html"
    if not index_path.is_file():
        return

    assets_dir = dist_root / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", _ImmutableAssetFiles(directory=assets_dir), name="web-assets")

    @app.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        include_in_schema=False,
    )
    async def _serve_spa(full_path: str, request: Request) -> FileResponse:
        normalized = full_path.replace("\\", "/").lstrip("/").lower()
        if normalized == "api" or normalized.startswith("api/"):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="not found")
        if request.method != "GET":
            raise HTTPException(
                status_code=status.HTTP_405_METHOD_NOT_ALLOWED,
                detail="Method Not Allowed",
            )
        if "\x00" in full_path:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="not found")
        if full_path:
            candidate = (dist_root / full_path).resolve()
            if not candidate.is_relative_to(dist_root):
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="not found")
            if candidate.is_file():
                return FileResponse(candidate)
        return FileResponse(index_path, headers={"Cache-Control": "no-cache"})


async def _hydrate_persisted_solver(
    app: FastAPI,
    store: Store,
    secret_box: SecretBox,
) -> None:
    from certguard.controller.api.providers import CLOUDFLARE_TOKEN_CONTEXT
    from certguard.controller.crypto import SecretBoxError
    from certguard.controller.db.models import ControllerSettings
    from certguard.controller.dns.cloudflare import CloudflareDnsSolver

    async with store.read() as session:
        row = await session.get(ControllerSettings, "default")
    if row is None or row.cloudflare_api_token_enc is None:
        return
    try:
        token = secret_box.decrypt(
            row.cloudflare_api_token_enc,
            context=CLOUDFLARE_TOKEN_CONTEXT,
        ).decode("utf-8")
    except (SecretBoxError, UnicodeDecodeError):
        logger.exception("failed to decrypt persisted Cloudflare API token on startup")
        return
    loaded_solver = CloudflareDnsSolver(token, zone_id=row.cloudflare_zone_id)
    app.state.apply_solver(loaded_solver)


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
    validate_startup_auth_policy(config)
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
