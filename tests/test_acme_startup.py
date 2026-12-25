from __future__ import annotations

import base64
import json
import os
import ssl
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import certguard.controller.app as app_module
from certguard.controller.acme.ari import AriClient
from certguard.controller.acme.rfc8555 import Rfc8555Client
from certguard.controller.app import create_app
from certguard.controller.config import (
    _ACME_ACCOUNT_CONTEXT,
    _AGENT_CA_CONTEXT,
    ControllerConfig,
    build_acme_ssl_context,
    load_or_create_acme_account,
    save_acme_account_metadata,
)
from certguard.controller.crypto import AgentCA, DecryptionError, SecretBox
from certguard.controller.db.models import Base
from certguard.controller.db.store import Store

_DIR_URL = "https://acme.example.test/dir"
_DIR_URL_ALT = "https://acme-alt.example.test/dir"


def _make_box() -> SecretBox:
    return SecretBox({"k1": os.urandom(32)}, "k1")


def _encode_key_b64() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")


async def _make_store(tmp_path: Path, name: str = "test.db") -> tuple[Store, str]:
    db_path = tmp_path / name
    url = f"sqlite+aiosqlite:///{db_path}"
    store = Store(url)
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return store, url


def _make_acme_transport(
    directory_url: str,
    account_url: str,
    requests_log: list[httpx.Request],
) -> httpx.MockTransport:
    base = directory_url.rsplit("/", 1)[0]
    new_nonce = f"{base}/new-nonce"
    new_account = f"{base}/new-account"
    new_order = f"{base}/new-order"
    renewal_info = f"{base}/ari"

    def _handler(request: httpx.Request) -> httpx.Response:
        requests_log.append(request)
        if request.method == "GET" and str(request.url) == directory_url:
            return httpx.Response(
                200,
                headers={"Replay-Nonce": "nonce-1"},
                json={
                    "newNonce": new_nonce,
                    "newAccount": new_account,
                    "newOrder": new_order,
                    "renewalInfo": renewal_info,
                },
            )
        if request.method == "HEAD" and str(request.url) == new_nonce:
            return httpx.Response(200, headers={"Replay-Nonce": "nonce-2"})
        if request.method == "POST" and str(request.url) == new_account:
            return httpx.Response(
                201,
                headers={"Location": account_url, "Replay-Nonce": "nonce-3"},
                json={"status": "valid", "contact": ["mailto:ops@example.test"]},
            )
        return httpx.Response(404)

    return httpx.MockTransport(_handler)


class _TrackingRfc8555Client(Rfc8555Client):
    def __init__(self, *args: Any, tracker: dict[str, int], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._tracker = tracker

    async def aclose(self) -> None:
        self._tracker["acme_closed"] = self._tracker.get("acme_closed", 0) + 1
        await super().aclose()


class _TrackingAriClient(AriClient):
    def __init__(self, *args: Any, tracker: dict[str, int], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._tracker = tracker

    async def aclose(self) -> None:
        self._tracker["ari_closed"] = self._tracker.get("ari_closed", 0) + 1
        await super().aclose()


def test_config_from_env_parses_and_validates_acme_fields(tmp_path: Path) -> None:
    env = {
        "CERTGUARD_DATA_DIR": str(tmp_path),
        "CERTGUARD_ACME_DIRECTORY_URL": _DIR_URL,
        "CERTGUARD_ACME_ACCOUNT_KEY_ENVELOPE_PATH": str(tmp_path / "custom.key.enc"),
        "CERTGUARD_ACME_ACCOUNT_METADATA_PATH": str(tmp_path / "custom.json"),
        "CERTGUARD_ACME_CONTACT_EMAILS": " ops@example.test , , sec@example.test ",
        "CERTGUARD_ACME_TOS_AGREED": "YES",
    }
    cfg = ControllerConfig.from_env(env)
    assert cfg.acme_directory_url == _DIR_URL
    assert cfg.resolved_acme_account_key_envelope_path == tmp_path / "custom.key.enc"
    assert cfg.resolved_acme_account_metadata_path == tmp_path / "custom.json"
    assert cfg.acme_contact_emails == ("ops@example.test", "sec@example.test")
    assert cfg.acme_tos_agreed is True

    default_cfg = ControllerConfig.from_env({"CERTGUARD_DATA_DIR": str(tmp_path)})
    assert default_cfg.resolved_acme_account_key_envelope_path == tmp_path / "acme-account.key.enc"
    assert default_cfg.resolved_acme_account_metadata_path == tmp_path / "acme-account.json"
    assert default_cfg.acme_contact_emails == ()
    assert default_cfg.acme_tos_agreed is False

    for false_val in ("0", "false", "FALSE", "no", " No "):
        assert (
            ControllerConfig.from_env({"CERTGUARD_ACME_TOS_AGREED": false_val}).acme_tos_agreed
            is False
        )
    for true_val in ("1", "true", "True", "yes"):
        assert (
            ControllerConfig.from_env({"CERTGUARD_ACME_TOS_AGREED": true_val}).acme_tos_agreed
            is True
        )

    with pytest.raises(ValueError, match="CERTGUARD_ACME_TOS_AGREED"):
        ControllerConfig.from_env({"CERTGUARD_ACME_TOS_AGREED": "maybe"})

    for bad_url in (
        "ftp://acme.example.test/dir",
        "https://",
        " https://acme.example.test/dir",
        "https://acme.example.test/dir ",
        "https://acme.example.test/dir with spaces",
        "not-a-url",
    ):
        with pytest.raises(ValueError, match="acme_directory_url"):
            ControllerConfig.from_env({"CERTGUARD_ACME_DIRECTORY_URL": bad_url})

    for bad_email in ("", "   ", "ops @example.test", "ops\t@example.test"):
        with pytest.raises(ValueError, match="acme_contact_emails"):
            ControllerConfig(acme_contact_emails=(bad_email,))


def test_build_acme_ssl_context(tmp_path: Path) -> None:
    assert build_acme_ssl_context(ControllerConfig(data_dir=tmp_path)) is None

    ca_pem = AgentCA.generate().export_ca_cert_pem()
    ca_path = tmp_path / "pebble-ca.pem"
    ca_path.write_bytes(ca_pem)
    ctx = build_acme_ssl_context(ControllerConfig(data_dir=tmp_path, acme_ssl_ca_path=ca_path))
    assert isinstance(ctx, ssl.SSLContext)

    missing_path = tmp_path / "missing.pem"
    with pytest.raises(ValueError, match="not found"):
        build_acme_ssl_context(ControllerConfig(data_dir=tmp_path, acme_ssl_ca_path=missing_path))

    bad_pem_path = tmp_path / "bad.pem"
    bad_pem_path.write_text("not a valid certificate\n", encoding="ascii")
    with pytest.raises(ValueError, match="failed to load ACME SSL CA bundle"):
        build_acme_ssl_context(ControllerConfig(data_dir=tmp_path, acme_ssl_ca_path=bad_pem_path))


def test_load_or_create_acme_account_persistence_and_validation(tmp_path: Path) -> None:
    box = _make_box()
    with pytest.raises(ValueError, match="acme_directory_url"):
        load_or_create_acme_account(ControllerConfig(data_dir=tmp_path), box)

    cfg = ControllerConfig(data_dir=tmp_path, acme_directory_url=_DIR_URL)
    created = load_or_create_acme_account(cfg, box)
    assert created.account_url is None
    assert created.directory_url == _DIR_URL

    env_path = cfg.resolved_acme_account_key_envelope_path
    meta_path = cfg.resolved_acme_account_metadata_path
    assert (env_path.stat().st_mode & 0o777) == 0o600
    raw_envelope = env_path.read_text(encoding="ascii").strip()
    decrypted = box.decrypt(raw_envelope, context=_ACME_ACCOUNT_CONTEXT)
    assert decrypted == created.account_key_pem
    loaded_key = serialization.load_pem_private_key(decrypted, password=None)
    assert isinstance(loaded_key, ec.EllipticCurvePrivateKey)
    assert isinstance(loaded_key.curve, ec.SECP256R1)

    with pytest.raises(DecryptionError):
        box.decrypt(raw_envelope, context=_AGENT_CA_CONTEXT)

    save_acme_account_metadata(
        cfg,
        directory_url=_DIR_URL,
        account_url="https://acme.example.test/acct/1",
    )
    assert (meta_path.stat().st_mode & 0o777) == 0o644
    reused = load_or_create_acme_account(cfg, box)
    assert reused.account_key_pem == created.account_key_pem
    assert reused.account_url == "https://acme.example.test/acct/1"

    alt_cfg = ControllerConfig(data_dir=tmp_path, acme_directory_url=_DIR_URL_ALT)
    switched = load_or_create_acme_account(alt_cfg, box)
    assert switched.account_key_pem == created.account_key_pem
    assert switched.account_url is None

    # Corrupt metadata is rejected.
    meta_path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(RuntimeError, match="corrupt ACME account metadata"):
        load_or_create_acme_account(cfg, box)

    meta_path.write_text(json.dumps(["not", "a", "dict"]), encoding="utf-8")
    with pytest.raises(RuntimeError, match="corrupt ACME account metadata"):
        load_or_create_acme_account(cfg, box)

    meta_path.write_text(
        json.dumps({"directory_url": _DIR_URL, "account_url": ""}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="corrupt ACME account metadata"):
        load_or_create_acme_account(cfg, box)
    meta_path.unlink()

    # Envelope encrypted with _AGENT_CA_CONTEXT is rejected and untouched.
    wrong_ctx_env = box.encrypt(created.account_key_pem, context=_AGENT_CA_CONTEXT) + "\n"
    env_path.write_text(wrong_ctx_env, encoding="ascii")
    with pytest.raises(DecryptionError):
        load_or_create_acme_account(cfg, box)
    assert env_path.read_text(encoding="ascii") == wrong_ctx_env

    # Corrupt undecryptable envelope is rejected and untouched.
    corrupt_bytes = b"corrupt-envelope-payload\n"
    env_path.write_bytes(corrupt_bytes)
    with pytest.raises(DecryptionError):
        load_or_create_acme_account(cfg, box)
    assert env_path.read_bytes() == corrupt_bytes

    # Non-P-256 key is rejected and untouched.
    p384_pem = ec.generate_private_key(ec.SECP384R1()).private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    p384_env = (box.encrypt(p384_pem, context=_ACME_ACCOUNT_CONTEXT) + "\n").encode("ascii")
    env_path.write_bytes(p384_env)
    with pytest.raises(ValueError, match="P-256"):
        load_or_create_acme_account(cfg, box)
    assert env_path.read_bytes() == p384_env

    # Invalid PEM bytes inside a valid envelope are rejected and untouched.
    bad_pem_env = (box.encrypt(b"not-a-pem", context=_ACME_ACCOUNT_CONTEXT) + "\n").encode("ascii")
    env_path.write_bytes(bad_pem_env)
    with pytest.raises(ValueError, match="PEM"):
        load_or_create_acme_account(cfg, box)
    assert env_path.read_bytes() == bad_pem_env


async def test_unset_directory_url_leaves_acme_and_ari_none(tmp_path: Path) -> None:
    store, db_url = await _make_store(tmp_path)
    cfg = ControllerConfig(database_url=db_url, data_dir=tmp_path)
    app = create_app(cfg, store=store, agent_ca=AgentCA.generate(), secret_box=_make_box())
    assert app.state.acme is None
    assert app.state.ari_client is None
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://test") as client:
            resp = await client.get("/api/providers")
            assert resp.status_code == 200
            assert resp.json()["acme_configured"] is False
    await store.dispose()


async def test_lifespan_refuses_registration_without_tos_and_closes_clients(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests_log: list[httpx.Request] = []
    tracker: dict[str, int] = {}
    transport = _make_acme_transport(_DIR_URL, "https://acme.example.test/acct/1", requests_log)

    def _fake_acme(*args: Any, **kwargs: Any) -> _TrackingRfc8555Client:
        return _TrackingRfc8555Client(*args, tracker=tracker, transport=transport, **kwargs)

    def _fake_ari(*args: Any, **kwargs: Any) -> _TrackingAriClient:
        return _TrackingAriClient(*args, tracker=tracker, **kwargs)

    monkeypatch.setattr(app_module, "Rfc8555Client", _fake_acme)
    monkeypatch.setattr(app_module, "AriClient", _fake_ari)

    store, db_url = await _make_store(tmp_path)
    cfg = ControllerConfig(
        database_url=db_url,
        data_dir=tmp_path,
        acme_directory_url=_DIR_URL,
        acme_contact_emails=("ops@example.test",),
        acme_tos_agreed=False,
    )
    app = create_app(cfg, store=store, agent_ca=AgentCA.generate(), secret_box=_make_box())
    with pytest.raises(RuntimeError, match="CERTGUARD_ACME_TOS_AGREED=1"):
        async with app.router.lifespan_context(app):
            pass

    assert requests_log == []
    assert tracker == {"acme_closed": 1, "ari_closed": 1}
    assert not cfg.resolved_acme_account_metadata_path.exists()
    await store.dispose()


async def test_lifespan_registers_once_reuses_and_handles_directory_change(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests_log: list[httpx.Request] = []
    tracker: dict[str, int] = {}
    current_dir = {"url": _DIR_URL, "acct": "https://acme.example.test/acct/1"}

    def _fake_acme(*args: Any, **kwargs: Any) -> _TrackingRfc8555Client:
        t = _make_acme_transport(current_dir["url"], current_dir["acct"], requests_log)
        return _TrackingRfc8555Client(*args, tracker=tracker, transport=t, **kwargs)

    def _fake_ari(*args: Any, **kwargs: Any) -> _TrackingAriClient:
        return _TrackingAriClient(*args, tracker=tracker, **kwargs)

    monkeypatch.setattr(app_module, "Rfc8555Client", _fake_acme)
    monkeypatch.setattr(app_module, "AriClient", _fake_ari)

    box = _make_box()
    store, db_url = await _make_store(tmp_path)

    # First startup registers account and persists metadata; provider DTO reports acme_configured=True.
    cfg = ControllerConfig(
        database_url=db_url,
        data_dir=tmp_path,
        acme_directory_url=_DIR_URL,
        acme_contact_emails=("ops@example.test",),
        acme_tos_agreed=True,
    )
    app1 = create_app(cfg, store=store, agent_ca=AgentCA.generate(), secret_box=box)
    async with app1.router.lifespan_context(app1):
        assert app1.state.acme is not None
        assert app1.state.ari_client is not None
        assert app1.state.acme.account_url == "https://acme.example.test/acct/1"
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app1),
            base_url="https://test",
        ) as client:
            dto = (await client.get("/api/providers")).json()
            assert dto["acme_configured"] is True
            assert dto["acme_directory_url"] == _DIR_URL

    assert any(req.url.path == "/new-account" for req in requests_log)
    assert tracker == {"acme_closed": 1, "ari_closed": 1}
    saved_meta = json.loads(cfg.resolved_acme_account_metadata_path.read_text(encoding="utf-8"))
    assert saved_meta == {
        "directory_url": _DIR_URL,
        "account_url": "https://acme.example.test/acct/1",
    }
    first_envelope = cfg.resolved_acme_account_key_envelope_path.read_bytes()

    # Restart reuses cached account_url with zero newAccount HTTP calls.
    requests_log.clear()
    app2 = create_app(cfg, store=store, agent_ca=AgentCA.generate(), secret_box=box)
    async with app2.router.lifespan_context(app2):
        assert app2.state.acme.account_url == "https://acme.example.test/acct/1"

    assert requests_log == []
    assert tracker == {"acme_closed": 2, "ari_closed": 2}
    assert cfg.resolved_acme_account_key_envelope_path.read_bytes() == first_envelope

    # Changing directory_url ignores stale URL and registers fresh on the new directory.
    requests_log.clear()
    current_dir["url"] = _DIR_URL_ALT
    current_dir["acct"] = "https://acme-alt.example.test/acct/2"
    alt_cfg = ControllerConfig(
        database_url=db_url,
        data_dir=tmp_path,
        acme_directory_url=_DIR_URL_ALT,
        acme_contact_emails=("ops@example.test",),
        acme_tos_agreed=True,
    )
    app3 = create_app(alt_cfg, store=store, agent_ca=AgentCA.generate(), secret_box=box)
    async with app3.router.lifespan_context(app3):
        assert app3.state.acme.account_url == "https://acme-alt.example.test/acct/2"

    assert any(req.url.path == "/new-account" for req in requests_log)
    assert tracker == {"acme_closed": 3, "ari_closed": 3}
    assert json.loads(alt_cfg.resolved_acme_account_metadata_path.read_text(encoding="utf-8")) == {
        "directory_url": _DIR_URL_ALT,
        "account_url": "https://acme-alt.example.test/acct/2",
    }
    await store.dispose()


async def test_caller_injected_clients_are_not_closed_and_agent_ca_without_secret_box(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tracker: dict[str, int] = {}
    requests_log: list[httpx.Request] = []
    injected_acme = _TrackingRfc8555Client(
        _DIR_URL,
        load_or_create_acme_account(
            ControllerConfig(data_dir=tmp_path / "inj", acme_directory_url=_DIR_URL),
            _make_box(),
        ).account_key_pem,
        account_url="https://acme.example.test/acct/injected",
        tracker=tracker,
        transport=_make_acme_transport(
            _DIR_URL,
            "https://acme.example.test/acct/injected",
            requests_log,
        ),
    )
    injected_ari = _TrackingAriClient(tracker=tracker)

    store, db_url = await _make_store(tmp_path, "inj.db")
    cfg = ControllerConfig(
        database_url=db_url,
        data_dir=tmp_path / "inj",
        acme_directory_url=_DIR_URL,
        acme_tos_agreed=False,
    )
    app = create_app(
        cfg,
        store=store,
        agent_ca=AgentCA.generate(),
        acme=injected_acme,
        ari_client=injected_ari,
    )
    async with app.router.lifespan_context(app):
        assert app.state.acme is injected_acme
        assert app.state.ari_client is injected_ari
        assert app.state.secret_box is None

    assert tracker == {}
    await injected_acme.aclose()
    await injected_ari.aclose()

    # Passing agent_ca without secret_box loads SecretBox.from_env() when constructing owned ACME.
    monkeypatch.setenv("CERTGUARD_MASTER_KEY", _encode_key_b64())
    monkeypatch.setenv("CERTGUARD_MASTER_KEY_ID", "k1")
    monkeypatch.setattr(
        app_module,
        "Rfc8555Client",
        lambda *args, **kwargs: _TrackingRfc8555Client(
            *args,
            tracker=tracker,
            transport=_make_acme_transport(
                _DIR_URL,
                "https://acme.example.test/acct/env",
                requests_log,
            ),
            **kwargs,
        ),
    )
    monkeypatch.setattr(
        app_module,
        "AriClient",
        lambda *args, **kwargs: _TrackingAriClient(*args, tracker=tracker, **kwargs),
    )

    env_cfg = ControllerConfig(
        database_url=db_url,
        data_dir=tmp_path / "from-env",
        acme_directory_url=_DIR_URL,
        acme_tos_agreed=True,
    )
    env_app = create_app(env_cfg, store=store, agent_ca=AgentCA.generate())
    assert isinstance(env_app.state.secret_box, SecretBox)
    async with env_app.router.lifespan_context(env_app):
        assert env_app.state.acme.account_url == "https://acme.example.test/acct/env"
    assert tracker == {"acme_closed": 2, "ari_closed": 2}
    await store.dispose()
