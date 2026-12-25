from __future__ import annotations

import asyncio
import base64
import json
import os
import signal
import ssl
import subprocess
import sys
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import websockets
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import func, select

from certguard.agent.client import (
    AgentRunner,
    CaCertFilePin,
    SpkiSha256Pin,
    TlsPinMismatchError,
    enroll_agent_client,
    reenroll_agent_client,
)
from certguard.agent.state import AgentInstanceState, InstanceStore
from certguard.agent.tls_probe import probe_tls
from certguard.controller.acme.provider import generate_account_key_pem
from certguard.controller.acme.rfc8555 import Rfc8555Client
from certguard.controller.agents.hub import create_join_token, revoke_agent
from certguard.controller.agents.sync import handle_deployment_reported
from certguard.controller.app import build_uvicorn_server, create_app
from certguard.controller.config import (
    _ACME_ACCOUNT_CONTEXT,
    _AGENT_CA_CONTEXT,
    ControllerConfig,
    load_or_create_agent_ca,
)
from certguard.controller.crypto import DecryptionError, SecretBox
from certguard.controller.db.models import (
    AuditLog,
    Base,
    CertificatePolicy,
    IssuedCert,
    Order,
    ServerCertificateInstance,
)
from certguard.controller.db.store import Store
from certguard.protocol.messages import (
    CsrDirective,
    DeployDirective,
    DeploymentReported,
    DesiredAgentState,
    InstanceDesiredState,
)

from .pebble_harness import (
    PEBBLE_DIRECTORY_URL,
    ChallTestSrvSolver,
    LiveServerAdapter,
    LiveTlsServer,
    allow_all_caa,
    fetch_pebble_root_ca_pem,
    fetch_pebble_wfe_ca_pem,
    free_port,
    generate_controller_tls,
    make_bootstrap_tls_pair,
    pebble_enabled,
    unique_domain,
    wait_until,
)

pytestmark = [
    pytest.mark.pebble,
    pytest.mark.skipif(
        not pebble_enabled(),
        reason="Set CERTGUARD_PEBBLE_E2E=1 with Pebble docker compose running",
    ),
]


async def _setup_pebble_stack(tmp_path: Path) -> dict[str, Any]:
    pebble_wfe_pem = await fetch_pebble_wfe_ca_pem()
    pebble_wfe_ssl_ctx = ssl.create_default_context(cadata=pebble_wfe_pem.decode("ascii"))
    pebble_root_pem = await fetch_pebble_root_ca_pem()
    pebble_ssl_ctx = ssl.create_default_context(cadata=pebble_root_pem.decode("ascii"))
    acme = Rfc8555Client(
        PEBBLE_DIRECTORY_URL,
        generate_account_key_pem(),
        ssl_context=pebble_wfe_ssl_ctx,
    )
    await acme.create_account(["ops@example.test"], terms_of_service_agreed=True)
    solver = ChallTestSrvSolver()

    db_path = tmp_path / "pebble.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    ca_pem, srv_cert, srv_key, spki_pin = generate_controller_tls(("localhost", "127.0.0.1"))
    ca_path = tmp_path / "ctrl-ca.pem"
    sp = tmp_path / "ctrl.pem"
    kp = tmp_path / "ctrl.key"
    ca_path.write_bytes(ca_pem)
    sp.write_bytes(srv_cert)
    kp.write_bytes(srv_key)

    box = SecretBox({"k1": os.urandom(32)}, "k1")
    cfg = ControllerConfig(
        database_url=f"sqlite+aiosqlite:///{db_path}",
        data_dir=tmp_path / "ctrl",
        host="127.0.0.1",
        port=free_port(),
        acme_directory_url=PEBBLE_DIRECTORY_URL,
        tls_cert_path=sp,
        tls_key_path=kp,
        revocation_sweep_seconds=0.1,
    )
    agent_ca = load_or_create_agent_ca(cfg, box)
    app = create_app(
        cfg,
        store=store,
        agent_ca=agent_ca,
        acme=acme,
        solver=solver,
        caa_resolver=allow_all_caa,
        issuance_poll_interval_seconds=0.2,
    )
    server = build_uvicorn_server(app, cfg)
    server_task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=10.0)

    return {
        "store": store,
        "acme": acme,
        "solver": solver,
        "app": app,
        "server": server,
        "server_task": server_task,
        "url": f"https://localhost:{cfg.port}",
        "ca_path": ca_path,
        "ca_pem": ca_pem,
        "spki_pin": spki_pin,
        "pebble_ssl_ctx": pebble_ssl_ctx,
        "pebble_root_pem": pebble_root_pem,
    }


async def _teardown_stack(stack: dict[str, Any]) -> None:
    stack["server"].should_exit = True
    await stack["server_task"]
    await stack["acme"].aclose()
    await stack["solver"].aclose()
    await stack["store"].dispose()


async def _seed_policy_instance(
    stack: dict[str, Any],
    *,
    agent_id: str,
    domain: str,
    delegated_target: str,
    listen_port: int,
    instance_id: str = "inst-e2e",
) -> None:
    await stack["solver"].register_cname(domain, delegated_target)
    now = datetime.now(UTC)
    async with stack["store"].write() as session:
        session.add(
            CertificatePolicy(
                id=f"pol-{instance_id}",
                identifiers=[domain],
                ca_environment="pebble",
                challenge_method="dns-01",
                delegated_cname_target=delegated_target,
                key_algorithm="ecdsa-p256",
                rekey=True,
                caa_check_enabled=False,
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            ServerCertificateInstance(
                id=instance_id,
                policy_id=f"pol-{instance_id}",
                agent_id=agent_id,
                desired_generation=1,
                deployment_epoch=0,
                listen_address="127.0.0.1",
                listen_port=listen_port,
                sni_hostname=domain,
                adapter="nginx",
                created_at=now,
                updated_at=now,
            )
        )


async def test_pebble_disconnects_mid_issuance_and_after_deploy(tmp_path: Path) -> None:
    stack = await _setup_pebble_stack(tmp_path)
    domain, alias = unique_domain("disc")
    certs_dir = tmp_path / "certs"
    ag_dir = tmp_path / "agent"
    inst_store = InstanceStore(certs_dir)
    _, boot_cert, boot_key = make_bootstrap_tls_pair(domain)
    async with LiveTlsServer(inst_store.instance_dir("inst-disc") / "current", boot_cert, boot_key) as tls_srv:
        adapter = LiveServerAdapter(tls_srv)
        try:
            _, token = await create_join_token(stack["store"], ttl_seconds=60)
            ident = await enroll_agent_client(
                stack["url"],
                pin=CaCertFilePin(stack["ca_path"]),
                join_token=token,
                state_dir=ag_dir,
                hostname="edge-disc",
            )
            await _seed_policy_instance(
                stack,
                agent_id=ident.agent_id,
                domain=domain,
                delegated_target=alias,
                listen_port=tls_srv.port,
                instance_id="inst-disc",
            )

            stop1 = asyncio.Event()
            runner1 = AgentRunner(
                stack["url"],
                pin=CaCertFilePin(stack["ca_path"]),
                state_dir=ag_dir,
                instance_store=inst_store,
                adapters={"nginx": adapter},
                probe_trust_ssl_context=stack["pebble_ssl_ctx"],
                initial_backoff_seconds=0.1,
                max_backoff_seconds=0.5,
            )
            task1 = asyncio.create_task(runner1.run(stop1))
            # Wait until CSR lands, then immediately disconnect agent mid-issuance.
            async def _has_order_or_cert() -> bool:
                async with stack["store"].read() as s:
                    cnt = (await s.execute(select(func.count(Order.id)))).scalar_one()
                    return cnt >= 1

            await wait_until(_has_order_or_cert, timeout=15.0)
            await stack["app"].state.hub.disconnect_agent(ident.agent_id)
            stop1.set()
            await task1

            # Wait for Pebble issuance to finish while agent is offline.
            async def _has_issued() -> bool:
                async with stack["store"].read() as s:
                    cnt = (await s.execute(select(func.count(IssuedCert.id)))).scalar_one()
                    return cnt == 1

            await wait_until(_has_issued, timeout=15.0)

            # Reconnect agent and verify it deploys the Pebble certificate live.
            stop2 = asyncio.Event()
            runner2 = AgentRunner(
                stack["url"],
                pin=CaCertFilePin(stack["ca_path"]),
                state_dir=ag_dir,
                instance_store=inst_store,
                adapters={"nginx": adapter},
                probe_trust_ssl_context=stack["pebble_ssl_ctx"],
                initial_backoff_seconds=0.1,
                max_backoff_seconds=0.5,
            )
            task2 = asyncio.create_task(runner2.run(stop2))

            async def _is_verified() -> bool:
                async with stack["store"].read() as s:
                    inst = await s.get(ServerCertificateInstance, "inst-disc")
                    return inst is not None and inst.observed_generation == 1

            await wait_until(_is_verified, timeout=15.0)
            async with stack["store"].read() as s:
                cert_row = (await s.execute(select(IssuedCert))).scalar_one()
                inst = await s.get(ServerCertificateInstance, "inst-disc")
                assert inst is not None
                assert inst.observed_fingerprint_sha256 == cert_row.leaf_fingerprint_sha256
                assert inst.deployment_epoch == 1

            # Live TLS check directly against the serving socket.
            probed = await probe_tls(
                "127.0.0.1",
                tls_srv.port,
                domain,
                cert_row.leaf_fingerprint_sha256,
                trust_ssl_context=stack["pebble_ssl_ctx"],
                timeout_seconds=3.0,
            )
            assert probed.leaf_fingerprint_sha256 == cert_row.leaf_fingerprint_sha256

            # Simulate lost DeploymentReported by replaying the same epoch=1 directive.
            reloads_before = adapter.reload_calls
            dup_report = await inst_store.apply_deploy(
                "inst-disc",
                DeployDirective(
                    generation=1,
                    deployment_epoch=1,
                    revision=inst.observed_revision or "gen-1-dup",
                    fullchain_pem=cert_row.fullchain_pem,
                    adapter="nginx",
                    listen_address="127.0.0.1",
                    listen_port=tls_srv.port,
                    sni_hostname=domain,
                ),
                adapter,
                runner2._make_probe_fn(),
            )
            assert dup_report.outcome == "skipped_stale"
            assert adapter.reload_calls == reloads_before
            stop2.set()
            await task2
        finally:
            await _teardown_stack(stack)


async def test_pebble_stale_epochs_and_out_of_order_reports(tmp_path: Path) -> None:
    stack = await _setup_pebble_stack(tmp_path)
    domain, alias = unique_domain("stale")
    inst_store = InstanceStore(tmp_path / "certs")
    ag_dir = tmp_path / "agent"
    _, boot_cert, boot_key = make_bootstrap_tls_pair(domain)
    async with LiveTlsServer(inst_store.instance_dir("inst-stale") / "current", boot_cert, boot_key) as tls_srv:
        adapter = LiveServerAdapter(tls_srv)
        try:
            _, token = await create_join_token(stack["store"], ttl_seconds=60)
            ident = await enroll_agent_client(
                stack["url"],
                pin=CaCertFilePin(stack["ca_path"]),
                join_token=token,
                state_dir=ag_dir,
                hostname="edge-stale",
            )
            await _seed_policy_instance(
                stack,
                agent_id=ident.agent_id,
                domain=domain,
                delegated_target=alias,
                listen_port=tls_srv.port,
                instance_id="inst-stale",
            )
            stop = asyncio.Event()
            runner = AgentRunner(
                stack["url"],
                pin=CaCertFilePin(stack["ca_path"]),
                state_dir=ag_dir,
                instance_store=inst_store,
                adapters={"nginx": adapter},
                probe_trust_ssl_context=stack["pebble_ssl_ctx"],
                initial_backoff_seconds=0.1,
            )
            task = asyncio.create_task(runner.run(stop))

            async def _converged() -> bool:
                async with stack["store"].read() as s:
                    inst = await s.get(ServerCertificateInstance, "inst-stale")
                    return inst is not None and inst.observed_generation == 1

            await wait_until(_converged, timeout=20.0)
            link_before = os.readlink(inst_store.instance_dir("inst-stale") / "current")
            reloads_before = adapter.reload_calls

            async with stack["store"].read() as s:
                cert_row = (await s.execute(select(IssuedCert))).scalar_one()
                inst = await s.get(ServerCertificateInstance, "inst-stale")
                assert inst is not None
                orig_fp = inst.observed_fingerprint_sha256

            stale_directive = DesiredAgentState(
                instances=(
                    InstanceDesiredState(
                        instance_id="inst-stale",
                        deploy=DeployDirective(
                            generation=1,
                            deployment_epoch=1,
                            revision="gen-1-stale",
                            fullchain_pem=cert_row.fullchain_pem,
                            adapter="nginx",
                            listen_address="127.0.0.1",
                            listen_port=tls_srv.port,
                            sni_hostname=domain,
                        ),
                    ),
                )
            )
            # Push stale snapshot through the real live WebSocket session.
            session = stack["app"].state.hub._sessions[ident.agent_id]
            await session.websocket.send_text(stale_directive.model_dump_json())

            async def _has_stale_audit() -> bool:
                async with stack["store"].read() as s:
                    cnt = (
                        await s.execute(
                            select(func.count(AuditLog.id)).where(
                                AuditLog.event_type == "deployment_report_stale_ignored"
                            )
                        )
                    ).scalar_one()
                    return cnt >= 1

            await wait_until(_has_stale_audit, timeout=10.0)
            assert os.readlink(inst_store.instance_dir("inst-stale") / "current") == link_before
            assert adapter.reload_calls == reloads_before

            # Out-of-order delayed report after retry bumps epoch to 2.
            async with stack["store"].write() as s:
                inst = await s.get(ServerCertificateInstance, "inst-stale")
                assert inst is not None
                inst.deployment_epoch = 2
            assert (
                await handle_deployment_reported(
                    stack["store"],
                    ident.agent_id,
                    DeploymentReported(
                        instance_id="inst-stale",
                        generation=1,
                        deployment_epoch=1,
                        outcome="rolled_back",
                        logs="delayed stale report",
                    ),
                )
                is False
            )
            async with stack["store"].read() as s:
                inst = await s.get(ServerCertificateInstance, "inst-stale")
                assert inst is not None
                assert inst.observed_fingerprint_sha256 == orig_fp
                assert inst.last_error is None
            stop.set()
            await task
        finally:
            await _teardown_stack(stack)


async def test_pebble_aborted_rekey_preserves_live_cert_and_recovers(tmp_path: Path) -> None:
    stack = await _setup_pebble_stack(tmp_path)
    domain, alias = unique_domain("rekey")
    inst_store = InstanceStore(tmp_path / "certs")
    ag_dir = tmp_path / "agent"
    _, boot_cert, boot_key = make_bootstrap_tls_pair(domain)
    async with LiveTlsServer(inst_store.instance_dir("inst-rekey") / "current", boot_cert, boot_key) as tls_srv:
        adapter = LiveServerAdapter(tls_srv)
        try:
            _, token = await create_join_token(stack["store"], ttl_seconds=60)
            ident = await enroll_agent_client(
                stack["url"],
                pin=CaCertFilePin(stack["ca_path"]),
                join_token=token,
                state_dir=ag_dir,
                hostname="edge-rekey",
            )
            await _seed_policy_instance(
                stack,
                agent_id=ident.agent_id,
                domain=domain,
                delegated_target=alias,
                listen_port=tls_srv.port,
                instance_id="inst-rekey",
            )
            stop = asyncio.Event()
            runner = AgentRunner(
                stack["url"],
                pin=CaCertFilePin(stack["ca_path"]),
                state_dir=ag_dir,
                instance_store=inst_store,
                adapters={"nginx": adapter},
                probe_trust_ssl_context=stack["pebble_ssl_ctx"],
                initial_backoff_seconds=0.1,
            )
            task = asyncio.create_task(runner.run(stop))

            async def _gen1_ok() -> bool:
                async with stack["store"].read() as s:
                    inst = await s.get(ServerCertificateInstance, "inst-rekey")
                    return inst is not None and inst.observed_generation == 1

            await wait_until(_gen1_ok, timeout=20.0)
            gen1_fp = tls_srv.active_fingerprint

            # Add a fresh unvalidated SAN and poison DNS so Pebble rejects gen-2 order.
            alt_domain = f"alt-{domain}"
            await stack["solver"].register_cname(alt_domain, alias)
            stack["solver"].poison_value = True
            async with stack["store"].write() as s:
                pol = await s.get(CertificatePolicy, "pol-inst-rekey")
                assert pol is not None
                pol.identifiers = [domain, alt_domain]
                inst = await s.get(ServerCertificateInstance, "inst-rekey")
                assert inst is not None
                inst.desired_generation = 2
            await stack["app"].state.hub.notify_agent(ident.agent_id)

            async def _gen2_invalid() -> bool:
                async with stack["store"].read() as s:
                    row = (
                        await s.execute(
                            select(Order).order_by(Order.created_at.desc()).limit(1)
                        )
                    ).scalar_one_or_none()
                    return row is not None and row.status == "invalid"

            await wait_until(_gen2_invalid, timeout=20.0)
            pending_gen2_key = inst_store.instance_dir("inst-rekey") / "pending" / "gen-2" / "private.key"
            assert pending_gen2_key.is_file()
            saved_gen2_key = pending_gen2_key.read_bytes()
            assert tls_srv.active_fingerprint == gen1_fp

            # Reconnect must reuse pending/gen-2/private.key instead of regenerating it.
            await stack["app"].state.hub.disconnect_agent(ident.agent_id)
            await asyncio.sleep(0.5)
            assert pending_gen2_key.read_bytes() == saved_gen2_key

            # Recover by restoring DNS and advancing to generation 3.
            stack["solver"].poison_value = False
            async with stack["store"].write() as s:
                inst = await s.get(ServerCertificateInstance, "inst-rekey")
                assert inst is not None
                inst.desired_generation = 3
            await stack["app"].state.hub.notify_agent(ident.agent_id)

            async def _gen3_ok() -> bool:
                async with stack["store"].read() as s:
                    inst = await s.get(ServerCertificateInstance, "inst-rekey")
                    return inst is not None and inst.observed_generation == 3

            await wait_until(_gen3_ok, timeout=20.0)
            assert tls_srv.active_fingerprint != gen1_fp
            assert not (inst_store.instance_dir("inst-rekey") / "pending" / "gen-2").exists()
            assert not (inst_store.instance_dir("inst-rekey") / "pending" / "gen-3").exists()
            stop.set()
            await task
        finally:
            await _teardown_stack(stack)


async def test_pebble_failed_validation_and_reload_rollback_without_new_order(
    tmp_path: Path,
) -> None:
    stack = await _setup_pebble_stack(tmp_path)
    domain, alias = unique_domain("reload")
    inst_store = InstanceStore(tmp_path / "certs")
    ag_dir = tmp_path / "agent"
    _, boot_cert, boot_key = make_bootstrap_tls_pair(domain)
    async with LiveTlsServer(inst_store.instance_dir("inst-reload") / "current", boot_cert, boot_key) as tls_srv:
        adapter = LiveServerAdapter(tls_srv)
        try:
            _, token = await create_join_token(stack["store"], ttl_seconds=60)
            ident = await enroll_agent_client(
                stack["url"],
                pin=CaCertFilePin(stack["ca_path"]),
                join_token=token,
                state_dir=ag_dir,
                hostname="edge-reload",
            )
            await _seed_policy_instance(
                stack,
                agent_id=ident.agent_id,
                domain=domain,
                delegated_target=alias,
                listen_port=tls_srv.port,
                instance_id="inst-reload",
            )
            stop = asyncio.Event()
            runner = AgentRunner(
                stack["url"],
                pin=CaCertFilePin(stack["ca_path"]),
                state_dir=ag_dir,
                instance_store=inst_store,
                adapters={"nginx": adapter},
                probe_trust_ssl_context=stack["pebble_ssl_ctx"],
                probe_timeout_seconds=0.5,
                probe_initial_backoff_seconds=0.05,
                initial_backoff_seconds=0.1,
            )
            task = asyncio.create_task(runner.run(stop))

            async def _gen1_ok() -> bool:
                async with stack["store"].read() as s:
                    inst = await s.get(ServerCertificateInstance, "inst-reload")
                    return inst is not None and inst.observed_generation == 1

            await wait_until(_gen1_ok, timeout=20.0)
            gen1_fp = tls_srv.active_fingerprint
            async with stack["store"].read() as s:
                order_count_gen1 = (await s.execute(select(func.count(Order.id)))).scalar_one()

            # Issue gen-2 while validation fails -> rejected_validation, zero reloads.
            adapter.fail_validate = True
            async with stack["store"].write() as s:
                inst = await s.get(ServerCertificateInstance, "inst-reload")
                assert inst is not None
                inst.desired_generation = 2
            await stack["app"].state.hub.notify_agent(ident.agent_id)

            async def _val_rejected() -> bool:
                async with stack["store"].read() as s:
                    cnt = (
                        await s.execute(
                            select(func.count(AuditLog.id)).where(
                                AuditLog.event_type == "deployment_rejected_validation"
                            )
                        )
                    ).scalar_one()
                    return cnt == 1

            await wait_until(_val_rejected, timeout=20.0)
            async with stack["store"].read() as s:
                orders_after_gen2 = (await s.execute(select(func.count(Order.id)))).scalar_one()
                assert orders_after_gen2 == order_count_gen1 + 1
            assert tls_srv.active_fingerprint == gen1_fp

            # Retry deploy with validation ok but broken reload -> rolled_back, no new Pebble order.
            adapter.fail_validate = False
            adapter.noop_reload = True
            async with stack["store"].write() as s:
                inst = await s.get(ServerCertificateInstance, "inst-reload")
                assert inst is not None
                inst.deployment_epoch += 1
            await stack["app"].state.hub.notify_agent(ident.agent_id)

            async def _rolled_back() -> bool:
                async with stack["store"].read() as s:
                    cnt = (
                        await s.execute(
                            select(func.count(AuditLog.id)).where(
                                AuditLog.event_type == "deployment_rolled_back"
                            )
                        )
                    ).scalar_one()
                    return cnt == 1

            await wait_until(_rolled_back, timeout=15.0)
            assert tls_srv.active_fingerprint == gen1_fp
            async with stack["store"].read() as s:
                assert (await s.execute(select(func.count(Order.id)))).scalar_one() == orders_after_gen2

            # Manual retry with healthy reload -> verified gen-2 with ZERO new Pebble orders.
            adapter.noop_reload = False
            async with stack["store"].write() as s:
                inst = await s.get(ServerCertificateInstance, "inst-reload")
                assert inst is not None
                inst.deployment_epoch += 1
            await stack["app"].state.hub.notify_agent(ident.agent_id)

            async def _gen2_ok() -> bool:
                async with stack["store"].read() as s:
                    inst = await s.get(ServerCertificateInstance, "inst-reload")
                    return inst is not None and inst.observed_generation == 2

            await wait_until(_gen2_ok, timeout=15.0)
            assert tls_srv.active_fingerprint != gen1_fp
            async with stack["store"].read() as s:
                assert (await s.execute(select(func.count(Order.id)))).scalar_one() == orders_after_gen2
            stop.set()
            await task
        finally:
            await _teardown_stack(stack)


async def test_pebble_restart_recovery_commit_and_rollback(tmp_path: Path) -> None:
    stack = await _setup_pebble_stack(tmp_path)
    domain, alias = unique_domain("recover")
    inst_store = InstanceStore(tmp_path / "certs")
    ag_dir = tmp_path / "agent"
    _, boot_cert, boot_key = make_bootstrap_tls_pair(domain)
    async with LiveTlsServer(inst_store.instance_dir("inst-rec") / "current", boot_cert, boot_key) as tls_srv:
        adapter = LiveServerAdapter(tls_srv)
        try:
            _, token = await create_join_token(stack["store"], ttl_seconds=60)
            ident = await enroll_agent_client(
                stack["url"],
                pin=CaCertFilePin(stack["ca_path"]),
                join_token=token,
                state_dir=ag_dir,
                hostname="edge-rec",
            )
            await _seed_policy_instance(
                stack,
                agent_id=ident.agent_id,
                domain=domain,
                delegated_target=alias,
                listen_port=tls_srv.port,
                instance_id="inst-rec",
            )
            stop1 = asyncio.Event()
            runner1 = AgentRunner(
                stack["url"],
                pin=CaCertFilePin(stack["ca_path"]),
                state_dir=ag_dir,
                instance_store=inst_store,
                adapters={"nginx": adapter},
                probe_trust_ssl_context=stack["pebble_ssl_ctx"],
                initial_backoff_seconds=0.1,
            )
            t1 = asyncio.create_task(runner1.run(stop1))

            async def _gen1_ok() -> bool:
                async with stack["store"].read() as s:
                    inst = await s.get(ServerCertificateInstance, "inst-rec")
                    return inst is not None and inst.observed_generation == 1

            await wait_until(_gen1_ok, timeout=20.0)
            stop1.set()
            await t1

            state1 = inst_store.load_state("inst-rec")
            assert state1.active_revision is not None
            gen1_fp = tls_srv.active_fingerprint

            # Crash A: symlink swapped to gen-1 candidate while live TLS still serves old boot cert
            # (simulating crash before reload succeeded) -> fresh runner rolls back and reports rolled_back.
            # First simulate a fresh gen-2 cert by bumping desired_generation and letting controller issue it.
            csr2 = inst_store.prepare_csr(
                "inst-rec",
                CsrDirective(generation=2, identifiers=(domain,), rekey=True),
            )
            async with stack["store"].write() as s:
                inst = await s.get(ServerCertificateInstance, "inst-rec")
                assert inst is not None
                inst.desired_generation = 2
            from certguard.controller.agents.sync import handle_csr_submitted

            assert await handle_csr_submitted(stack["store"], ident.agent_id, csr2) is True

            async def _gen2_issued() -> bool:
                async with stack["store"].read() as s:
                    cnt = (await s.execute(select(func.count(IssuedCert.id)))).scalar_one()
                    return cnt == 2

            await wait_until(_gen2_issued, timeout=20.0)
            async with stack["store"].read() as s:
                certs = list(
                    (await s.execute(select(IssuedCert).order_by(IssuedCert.created_at.asc())))
                    .scalars()
                    .all()
                )
                cert2 = certs[-1]
                inst = await s.get(ServerCertificateInstance, "inst-rec")
                assert inst is not None
                epoch2 = inst.deployment_epoch

            rev2 = f"gen-2-{cert2.leaf_fingerprint_sha256[:12]}"
            rel2 = inst_store.instance_dir("inst-rec") / "releases" / rev2
            rel2.mkdir(parents=True, exist_ok=True)
            key2_bytes = (inst_store.instance_dir("inst-rec") / "pending" / "gen-2" / "private.key").read_bytes()
            (rel2 / "private.key").write_bytes(key2_bytes)
            (rel2 / "fullchain.crt").write_text(cert2.fullchain_pem, encoding="utf-8")
            (rel2 / "metadata.json").write_text(
                json.dumps(
                    {
                        "instance_id": "inst-rec",
                        "generation": 2,
                        "deployment_epoch": epoch2,
                        "revision": rev2,
                        "leaf_fingerprint_sha256": cert2.leaf_fingerprint_sha256,
                        "not_after": cert2.not_after.isoformat(),
                        "adapter": "nginx",
                        "listen_address": "127.0.0.1",
                        "listen_port": tls_srv.port,
                        "sni_hostname": domain,
                    }
                ),
                encoding="utf-8",
            )
            current = inst_store.instance_dir("inst-rec") / "current"
            current.unlink()
            os.symlink(f"releases/{rev2}", current)
            inst_store.save_state(
                AgentInstanceState(
                    instance_id="inst-rec",
                    active_revision=state1.active_revision,
                    previous_revision=None,
                    last_attempted_epoch=state1.last_attempted_epoch,
                    in_progress_epoch=epoch2,
                )
            )

            # Subcase B: live TLS still serves gen-1 -> restarted agent rolls back to gen-1.
            # Spawn a real subprocess to prove cross-process recovery.
            stop2 = asyncio.Event()
            runner2 = AgentRunner(
                stack["url"],
                pin=CaCertFilePin(stack["ca_path"]),
                state_dir=ag_dir,
                instance_store=inst_store,
                adapters={"nginx": adapter},
                probe_trust_ssl_context=stack["pebble_ssl_ctx"],
                probe_timeout_seconds=0.5,
                probe_initial_backoff_seconds=0.05,
                initial_backoff_seconds=0.1,
            )
            t2 = asyncio.create_task(runner2.run(stop2))

            async def _rb_audit() -> bool:
                async with stack["store"].read() as s:
                    cnt = (
                        await s.execute(
                            select(func.count(AuditLog.id)).where(
                                AuditLog.event_type == "deployment_rolled_back"
                            )
                        )
                    ).scalar_one()
                    return cnt == 1

            await wait_until(_rb_audit, timeout=15.0)
            assert os.readlink(current) == f"releases/{state1.active_revision}"
            assert tls_srv.active_fingerprint == gen1_fp
            stop2.set()
            await t2

            # Subcase A: live TLS already serves gen-2 before state.json cleared in_progress_epoch.
            async with stack["store"].write() as s:
                inst = await s.get(ServerCertificateInstance, "inst-rec")
                assert inst is not None
                inst.deployment_epoch += 1
                epoch3 = inst.deployment_epoch
            current.unlink()
            os.symlink(f"releases/{rev2}", current)
            tls_srv.reload()
            inst_store.save_state(
                AgentInstanceState(
                    instance_id="inst-rec",
                    active_revision=state1.active_revision,
                    previous_revision=None,
                    last_attempted_epoch=epoch2,
                    in_progress_epoch=epoch3,
                )
            )
            # Run a real child Python process for startup recovery + WS report delivery.
            pebble_ca_file = tmp_path / "pebble-ca.pem"
            pebble_ca_file.write_bytes(stack["pebble_root_pem"])
            script = (
                "import asyncio, ssl; from pathlib import Path; "
                "from certguard.agent.client import AgentRunner, CaCertFilePin; "
                "from certguard.agent.state import InstanceStore; "
                "from certguard.agent.adapters.base import AdapterResult\n"
                "class NoopAdapter:\n"
                " name='nginx'\n"
                " @property\n"
                " def key_group(self): return None\n"
                " async def validate(self): return AdapterResult(True, 0, '', '')\n"
                " async def reload(self): return AdapterResult(True, 0, '', '')\n"
                "async def main():\n"
                f" ctx = ssl.create_default_context(cafile={str(pebble_ca_file)!r})\n"
                f" r = AgentRunner({stack['url']!r}, pin=CaCertFilePin(Path({str(stack['ca_path'])!r})), "
                f"state_dir=Path({str(ag_dir)!r}), instance_store=InstanceStore(Path({str(tmp_path / 'certs')!r})), "
                "adapters={'nginx': NoopAdapter()}, probe_trust_ssl_context=ctx, initial_backoff_seconds=0.1)\n"
                " await r.run()\n"
                "asyncio.run(main())\n"
            )
            proc = await asyncio.create_subprocess_exec(sys.executable, "-c", script)
            try:
                async def _gen2_verified() -> bool:
                    async with stack["store"].read() as s:
                        inst = await s.get(ServerCertificateInstance, "inst-rec")
                        return inst is not None and inst.observed_generation == 2

                await wait_until(_gen2_verified, timeout=15.0)
                assert inst_store.load_state("inst-rec").active_revision == rev2
                assert inst_store.load_state("inst-rec").in_progress_epoch is None
                assert not (inst_store.instance_dir("inst-rec") / "pending" / "gen-2").exists()
            finally:
                proc.kill()
                await proc.wait()
        finally:
            await _teardown_stack(stack)


async def test_pebble_enroll_pinning_replay_reenroll_and_revocation(tmp_path: Path) -> None:
    stack = await _setup_pebble_stack(tmp_path)
    try:
        _, token = await create_join_token(stack["store"], ttl_seconds=60)
        with pytest.raises(TlsPinMismatchError):
            await enroll_agent_client(
                stack["url"],
                pin=SpkiSha256Pin("0" * 64),
                join_token=token,
                state_dir=tmp_path / "bad",
                hostname="edge-bad",
            )

        ag_dir = tmp_path / "good"
        ident = await enroll_agent_client(
            stack["url"],
            pin=SpkiSha256Pin(stack["spki_pin"]),
            join_token=token,
            state_dir=ag_dir,
            hostname="edge-good",
        )
        trust = ssl.create_default_context(cadata=stack["ca_pem"].decode("ascii"))
        async with httpx.AsyncClient(verify=trust) as client:
            replay = await client.post(
                f"{stack['url']}/api/agents/enroll",
                json={
                    "join_token": token,
                    "hostname": "edge-replay",
                    "csr_pem": "ignored",
                },
            )
            assert replay.status_code == 401

        old_cert_path = tmp_path / "old.crt"
        old_key_path = tmp_path / "old.key"
        old_cert_path.write_bytes(ident.client_cert_path.read_bytes())
        old_key_path.write_bytes(ident.client_key_path.read_bytes())

        rotated = await reenroll_agent_client(
            stack["url"],
            pin=SpkiSha256Pin(stack["spki_pin"]),
            state_dir=ag_dir,
            identity=ident,
        )
        assert rotated.agent_id == ident.agent_id

        ws_url = f"wss://{stack['url'].removeprefix('https://')}/api/agents/ws"
        old_ctx = ssl.create_default_context(cadata=stack["ca_pem"].decode("ascii"))
        old_ctx.load_cert_chain(str(old_cert_path), str(old_key_path))
        with pytest.raises((websockets.InvalidStatus, websockets.ConnectionClosed, OSError)):
            async with websockets.connect(ws_url, ssl=old_ctx) as ws:
                await ws.recv()

        new_ctx = ssl.create_default_context(cadata=stack["ca_pem"].decode("ascii"))
        new_ctx.load_cert_chain(str(rotated.client_cert_path), str(rotated.client_key_path))
        async with websockets.connect(ws_url, ssl=new_ctx) as ws:
            _ = await ws.recv()
            assert await revoke_agent(stack["store"], stack["app"].state.hub, ident.agent_id) is True
            with pytest.raises(websockets.ConnectionClosed):
                await asyncio.wait_for(ws.recv(), timeout=2.0)

        with suppress(OSError):
            await wait_until(lambda: ident.agent_id not in stack["app"].state.hub.connected_agent_ids(), timeout=2.0)
    finally:
        await _teardown_stack(stack)


async def test_pebble_controller_cli_acme_ari_startup_and_restart_reuse(
    tmp_path: Path,
) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    db_path = tmp_path / "cli-pebble.db"
    db_url = f"sqlite+aiosqlite:///{db_path}"
    data_dir = tmp_path / "data"
    data_dir.mkdir()

    alembic_bin = str(Path(sys.executable).with_name("alembic"))
    certguard_bin = str(Path(sys.executable).with_name("certguard"))
    migrate_env = {**os.environ, "DATABASE_URL": db_url}
    migrate_proc = await asyncio.create_subprocess_exec(
        alembic_bin,
        "-c",
        str(repo_root / "alembic.ini"),
        "upgrade",
        "head",
        cwd=repo_root,
        env=migrate_env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    migrate_stdout, migrate_stderr = await asyncio.wait_for(
        migrate_proc.communicate(),
        timeout=30.0,
    )
    assert migrate_proc.returncode == 0, (
        f"alembic upgrade head failed ({migrate_proc.returncode}):\n"
        f"{migrate_stdout.decode('utf-8', errors='replace')}\n"
        f"{migrate_stderr.decode('utf-8', errors='replace')}"
    )

    ca_pem, srv_cert, srv_key, _ = generate_controller_tls(("localhost", "127.0.0.1"))
    srv_cert_path = tmp_path / "ctrl.pem"
    srv_key_path = tmp_path / "ctrl.key"
    srv_cert_path.write_bytes(srv_cert)
    srv_key_path.write_bytes(srv_key)

    pebble_wfe_pem = await fetch_pebble_wfe_ca_pem()
    pebble_ca_path = tmp_path / "pebble-wfe-ca.pem"
    pebble_ca_path.write_bytes(pebble_wfe_pem)

    raw_master_key = os.urandom(32)
    master_key_b64 = base64.urlsafe_b64encode(raw_master_key).decode("ascii")
    secret_box = SecretBox({"k1": raw_master_key}, "k1")

    base_env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("CERTGUARD_") and k != "DATABASE_URL"
    }
    base_env.update(
        {
            "DATABASE_URL": db_url,
            "CERTGUARD_DATA_DIR": str(data_dir),
            "CERTGUARD_HOST": "127.0.0.1",
            "CERTGUARD_TLS_CERT_PATH": str(srv_cert_path),
            "CERTGUARD_TLS_KEY_PATH": str(srv_key_path),
            "CERTGUARD_MASTER_KEY": master_key_b64,
            "CERTGUARD_MASTER_KEY_ID": "k1",
            "CERTGUARD_ACME_DIRECTORY_URL": PEBBLE_DIRECTORY_URL,
            "CERTGUARD_ACME_SSL_CA_PATH": str(pebble_ca_path),
            "CERTGUARD_ACME_CONTACT_EMAILS": "ops@example.test",
        }
    )

    refused_proc = await asyncio.create_subprocess_exec(
        certguard_bin,
        "controller",
        env={**base_env, "CERTGUARD_PORT": str(free_port())},
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    _, refused_stderr = await asyncio.wait_for(refused_proc.communicate(), timeout=15.0)
    assert refused_proc.returncode != 0
    assert "CERTGUARD_ACME_TOS_AGREED" in refused_stderr.decode("utf-8", errors="replace")

    trust_ctx = ssl.create_default_context(cadata=ca_pem.decode("ascii"))
    key_env_path = data_dir / "acme-account.key.enc"
    meta_path = data_dir / "acme-account.json"

    async def _wait_healthy(proc: asyncio.subprocess.Process, base_url: str, log_path: Path) -> None:
        async with httpx.AsyncClient(verify=trust_ctx, timeout=2.0) as client:
            async def _is_up() -> bool:
                if proc.returncode is not None:
                    raise AssertionError(
                        f"certguard controller exited early with code {proc.returncode}:\n"
                        f"{log_path.read_text(encoding='utf-8', errors='replace')}"
                    )
                with suppress(httpx.HTTPError):
                    resp = await client.get(f"{base_url}/api/health")
                    return resp.status_code == 200
                return False

            await wait_until(_is_up, timeout=15.0)

    async def _terminate_cleanly(proc: asyncio.subprocess.Process) -> None:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=10.0)
            except TimeoutError:
                proc.kill()
                await proc.wait()
                raise

    port1 = free_port()
    url1 = f"https://localhost:{port1}"
    log1 = tmp_path / "controller-1.log"
    run_env = {**base_env, "CERTGUARD_ACME_TOS_AGREED": "1", "CERTGUARD_PORT": str(port1)}
    with log1.open("wb") as log1_fh:
        proc1 = await asyncio.create_subprocess_exec(
            certguard_bin,
            "controller",
            env=run_env,
            stdout=log1_fh,
            stderr=subprocess.STDOUT,
        )
        try:
            await _wait_healthy(proc1, url1, log1)
            async with httpx.AsyncClient(verify=trust_ctx, timeout=5.0) as client:
                prov = await client.get(f"{url1}/api/providers")
                assert prov.status_code == 200
                prov_body = prov.json()
                assert prov_body["acme_configured"] is True
                assert prov_body["acme_directory_url"] == PEBBLE_DIRECTORY_URL
        finally:
            await _terminate_cleanly(proc1)
    assert proc1.returncode in (0, -signal.SIGTERM)

    assert key_env_path.is_file()
    assert (key_env_path.stat().st_mode & 0o777) == 0o600
    raw_envelope_bytes = key_env_path.read_bytes()
    envelope_text = raw_envelope_bytes.decode("ascii").strip()
    decrypted_key_pem = secret_box.decrypt(envelope_text, context=_ACME_ACCOUNT_CONTEXT)
    parsed_key = serialization.load_pem_private_key(decrypted_key_pem, password=None)
    assert isinstance(parsed_key, ec.EllipticCurvePrivateKey)
    assert isinstance(parsed_key.curve, ec.SECP256R1)
    with pytest.raises(DecryptionError):
        secret_box.decrypt(envelope_text, context=_AGENT_CA_CONTEXT)

    assert meta_path.is_file()
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["directory_url"] == PEBBLE_DIRECTORY_URL
    first_account_url = meta["account_url"]
    assert isinstance(first_account_url, str) and first_account_url.startswith("https://")

    port2 = free_port()
    url2 = f"https://localhost:{port2}"
    log2 = tmp_path / "controller-2.log"
    restart_env = {**base_env, "CERTGUARD_ACME_TOS_AGREED": "1", "CERTGUARD_PORT": str(port2)}
    with log2.open("wb") as log2_fh:
        proc2 = await asyncio.create_subprocess_exec(
            certguard_bin,
            "controller",
            env=restart_env,
            stdout=log2_fh,
            stderr=subprocess.STDOUT,
        )
        try:
            await _wait_healthy(proc2, url2, log2)
            async with httpx.AsyncClient(verify=trust_ctx, timeout=5.0) as client:
                prov2 = await client.get(f"{url2}/api/providers")
                assert prov2.status_code == 200
                prov2_body = prov2.json()
                assert prov2_body["acme_configured"] is True
                assert prov2_body["acme_directory_url"] == PEBBLE_DIRECTORY_URL
        finally:
            await _terminate_cleanly(proc2)
    assert proc2.returncode in (0, -signal.SIGTERM)

    assert key_env_path.read_bytes() == raw_envelope_bytes
    assert json.loads(meta_path.read_text(encoding="utf-8"))["account_url"] == first_account_url
