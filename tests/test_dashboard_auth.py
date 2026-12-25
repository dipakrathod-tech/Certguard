from __future__ import annotations

import logging
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from pathlib import Path

import httpx
import pytest

from certguard.controller.app import create_app
from certguard.controller.auth import (
    MAX_ACTIVE_SESSIONS,
    SESSION_COOKIE_NAME,
    OperatorAuthService,
)
from certguard.controller.config import (
    ControllerConfig,
    is_loopback_host,
    validate_startup_auth_policy,
)
from certguard.controller.crypto import AgentCA, SecretBox
from certguard.controller.db.models import Base
from certguard.controller.db.store import Store

_VALID_ADMIN_TOKEN = "correct-horse-battery-staple-99"


async def _build_app(
    tmp_path: Path,
    *,
    admin_token: str | None = None,
    session_ttl_seconds: int = 43200,
    auth_service: OperatorAuthService | None = None,
    with_web_dist: bool = False,
) -> tuple[httpx.ASGITransport, Store]:
    db_path = tmp_path / "auth.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    web_dist_dir: Path | None = None
    if with_web_dist:
        web_dist_dir = tmp_path / "dist"
        web_dist_dir.mkdir(parents=True, exist_ok=True)
        (web_dist_dir / "index.html").write_text(
            "<html><body>certguard-spa</body></html>",
            encoding="utf-8",
        )

    cfg = ControllerConfig(
        database_url=f"sqlite+aiosqlite:///{db_path}",
        data_dir=tmp_path,
        host="127.0.0.1",
        admin_token=admin_token,
        session_ttl_seconds=session_ttl_seconds,
        web_dist_dir=web_dist_dir,
    )
    app = create_app(
        cfg,
        store=store,
        agent_ca=AgentCA.generate(),
        secret_box=SecretBox({"k1": os.urandom(32)}, "k1"),
        auth_service=auth_service,
    )
    return httpx.ASGITransport(app=app), store


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", True),
        ("127.1.2.3", True),
        ("::1", True),
        ("[::1]", True),
        ("localhost", True),
        ("LOCALHOST", True),
        ("0.0.0.0", False),
        ("::", False),
        ("192.168.1.10", False),
        ("example.com", False),
        ("[fe80::1%eth0]", False),
        ("fe80::1%eth0", False),
        ("", False),
    ],
)
def test_is_loopback_host(host: str, expected: bool) -> None:
    assert is_loopback_host(host) is expected


def test_validate_startup_auth_policy(caplog: pytest.LogCaptureFixture) -> None:
    for non_loopback in ("0.0.0.0", "::", "192.168.1.10"):
        with pytest.raises(ValueError, match="CERTGUARD_ADMIN_TOKEN"):
            validate_startup_auth_policy(ControllerConfig(host=non_loopback))

    for loopback in ("127.0.0.1", "::1", "[::1]", "localhost"):
        validate_startup_auth_policy(ControllerConfig(host=loopback))

    with caplog.at_level(logging.WARNING):
        validate_startup_auth_policy(
            ControllerConfig(host="0.0.0.0", allow_unauthenticated_dashboard=True)
        )
    assert "CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD" in caplog.text

    validate_startup_auth_policy(
        ControllerConfig(host="0.0.0.0", admin_token=_VALID_ADMIN_TOKEN)
    )


def test_config_from_env_validates_auth_settings() -> None:
    assert ControllerConfig.from_env({}).admin_token is None
    assert ControllerConfig.from_env({"CERTGUARD_ADMIN_TOKEN": ""}).admin_token is None

    short_secret = "too-short-secret"[:-1]
    with pytest.raises(ValueError) as short_exc:
        ControllerConfig.from_env({"CERTGUARD_ADMIN_TOKEN": short_secret})
    assert short_secret not in str(short_exc.value)

    ws_secret = "contains whitespace token 12345"
    with pytest.raises(ValueError) as ws_exc:
        ControllerConfig.from_env({"CERTGUARD_ADMIN_TOKEN": ws_secret})
    assert ws_secret not in str(ws_exc.value)

    with pytest.raises(ValueError, match="whitespace"):
        ControllerConfig.from_env({"CERTGUARD_ADMIN_TOKEN": "   "})

    with pytest.raises(ValueError, match="CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD"):
        ControllerConfig.from_env({"CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD": "maybe"})

    for raw_true in ("1", "true", "TRUE", "yes"):
        cfg = ControllerConfig.from_env({"CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD": raw_true})
        assert cfg.allow_unauthenticated_dashboard is True
    for raw_false in ("0", "false", "no", ""):
        cfg = ControllerConfig.from_env({"CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD": raw_false})
        assert cfg.allow_unauthenticated_dashboard is False

    for bad_ttl in ("59", "604801"):
        with pytest.raises(ValueError, match="session_ttl_seconds"):
            ControllerConfig.from_env({"CERTGUARD_SESSION_TTL_SECONDS": bad_ttl})

    with pytest.raises(ValueError, match="session_ttl_seconds"):
        ControllerConfig(session_ttl_seconds=True)  # type: ignore[arg-type]


async def test_auth_disabled_allows_dashboard_without_cookie(tmp_path: Path) -> None:
    transport, store = await _build_app(tmp_path, admin_token=None)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="https://test") as client:
            status_resp = await client.get("/api/auth/status")
            assert status_resp.status_code == 200
            assert status_resp.json() == {"auth_required": False, "authenticated": True}

            login_resp = await client.post("/api/auth/session", json={"token": _VALID_ADMIN_TOKEN})
            assert login_resp.status_code == 404

            assert (await client.get("/api/overview")).status_code == 200
            assert (await client.get("/api/certificates")).status_code == 200
            assert (await client.get("/api/agents")).status_code == 200
            assert (await client.get("/api/providers")).status_code == 200
            assert (await client.get("/api/audit-logs")).status_code == 200
    finally:
        await store.dispose()


async def test_auth_enabled_protects_dashboard_and_exempts_agent_routes(
    tmp_path: Path,
) -> None:
    transport, store = await _build_app(
        tmp_path,
        admin_token=_VALID_ADMIN_TOKEN,
        with_web_dist=True,
    )
    try:
        async with httpx.AsyncClient(transport=transport, base_url="https://test") as client:
            assert (await client.get("/api/auth/status")).json() == {
                "auth_required": True,
                "authenticated": False,
            }

            for method, path in (
                ("GET", "/api/overview"),
                ("GET", "/api/certificates"),
                ("GET", "/api/agents"),
                ("POST", "/api/agents/join-tokens"),
                ("GET", "/api/providers"),
                ("GET", "/api/audit-logs"),
                ("GET", "/api/audit-logs/export"),
            ):
                resp = await client.request(method, path)
                assert resp.status_code == 401, f"{method} {path} -> {resp.status_code}"
                assert resp.json() == {"detail": "authentication required"}

            unknown = await client.get("/api/does-not-exist")
            assert unknown.status_code == 404
            assert unknown.json() == {"detail": "not found"}

            health = await client.get("/api/health")
            assert health.status_code == 200
            assert health.json() == {"status": "ok"}

            enroll = await client.post(
                "/api/agents/enroll",
                json={
                    "join_token": "invalid-join-token",
                    "hostname": "node-1.internal",
                    "csr_pem": "not-a-real-csr",
                },
            )
            assert enroll.status_code == 401
            assert enroll.json()["detail"] != "authentication required"

            bad_login = await client.post(
                "/api/auth/session",
                json={"token": "wrong-token-value-123456"},
            )
            assert bad_login.status_code == 401
            assert "set-cookie" not in bad_login.headers

            good_login = await client.post(
                "/api/auth/session",
                json={"token": _VALID_ADMIN_TOKEN},
            )
            assert good_login.status_code == 200
            assert good_login.json() == {"auth_required": True, "authenticated": True}

            set_cookie_header = good_login.headers["set-cookie"]
            parsed = SimpleCookie()
            parsed.load(set_cookie_header)
            assert SESSION_COOKIE_NAME in parsed
            morsel = parsed[SESSION_COOKIE_NAME]
            raw_session_value = morsel.value
            assert raw_session_value
            assert morsel["path"] == "/"
            assert morsel["httponly"]
            assert morsel["secure"]
            assert morsel["samesite"].lower() == "strict"
            assert not morsel["domain"]

            assert (await client.get("/api/auth/status")).json() == {
                "auth_required": True,
                "authenticated": True,
            }
            assert (await client.get("/api/overview")).status_code == 200
            assert (await client.get("/api/certificates")).status_code == 200
            assert (await client.get("/api/agents")).status_code == 200
            assert (await client.post("/api/agents/join-tokens")).status_code == 201
            assert (await client.get("/api/providers")).status_code == 200
            assert (await client.get("/api/audit-logs")).status_code == 200
            assert (await client.get("/api/audit-logs/export")).status_code == 200

            logout = await client.delete("/api/auth/session")
            assert logout.status_code == 200
            assert logout.json() == {"auth_required": True, "authenticated": False}
            clear_cookie = SimpleCookie()
            clear_cookie.load(logout.headers["set-cookie"])
            assert SESSION_COOKIE_NAME in clear_cookie
            assert clear_cookie[SESSION_COOKIE_NAME]["max-age"] == "0"
            assert clear_cookie[SESSION_COOKIE_NAME]["path"] == "/"
            assert clear_cookie[SESSION_COOKIE_NAME]["httponly"]
            assert clear_cookie[SESSION_COOKIE_NAME]["secure"]
            assert clear_cookie[SESSION_COOKIE_NAME]["samesite"].lower() == "strict"
            assert not clear_cookie[SESSION_COOKIE_NAME]["domain"]

            replay = await client.get(
                "/api/overview",
                headers={"cookie": f"{SESSION_COOKIE_NAME}={raw_session_value}"},
            )
            assert replay.status_code == 401
            assert replay.json() == {"detail": "authentication required"}
    finally:
        await store.dispose()


def test_session_ttl_expiry_and_eviction() -> None:
    current = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)

    def clock() -> datetime:
        return current

    service = OperatorAuthService(
        _VALID_ADMIN_TOKEN,
        session_ttl_seconds=120,
        clock=clock,
    )
    token = service.create_session()
    assert service.is_authenticated(token) is True

    current += timedelta(seconds=119)
    assert service.is_authenticated(token) is True

    current += timedelta(seconds=1)
    assert service.is_authenticated(token) is False

    tokens: list[str] = []
    for _ in range(MAX_ACTIVE_SESSIONS):
        tokens.append(service.create_session())
        current += timedelta(seconds=1)
    newest = service.create_session()
    assert service.is_authenticated(tokens[0]) is False
    assert service.is_authenticated(tokens[1]) is True
    assert service.is_authenticated(newest) is True


def test_cli_controller_fails_closed_before_creating_files(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    env = os.environ.copy()
    env.pop("CERTGUARD_ADMIN_TOKEN", None)
    env.pop("CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD", None)
    env["CERTGUARD_HOST"] = "0.0.0.0"
    env["CERTGUARD_DATA_DIR"] = str(data_dir)
    env["DATABASE_URL"] = f"sqlite+aiosqlite:///{data_dir / 'app.db'}"

    certguard_bin = Path(sys.executable).with_name("certguard")
    proc = subprocess.run(
        [str(certguard_bin), "controller"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "CERTGUARD_ADMIN_TOKEN" in proc.stderr
    assert list(data_dir.iterdir()) == []
