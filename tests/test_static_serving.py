from __future__ import annotations

import os
from pathlib import Path

import httpx

from certguard.controller.app import create_app
from certguard.controller.config import ControllerConfig
from certguard.controller.crypto import AgentCA, SecretBox
from certguard.controller.db.models import Base
from certguard.controller.db.store import Store


async def test_spa_static_serving_api_404_and_traversal_guard(tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (dist_dir / "index.html").write_text("<html><body>certguard-spa</body></html>", encoding="utf-8")
    (assets_dir / "app.js").write_text("console.log('ok')", encoding="utf-8")
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("TOP-SECRET", encoding="utf-8")

    db_path = tmp_path / "static.db"
    store = Store(f"sqlite+aiosqlite:///{db_path}")
    async with store._engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    cfg = ControllerConfig(
        database_url=f"sqlite+aiosqlite:///{db_path}",
        data_dir=tmp_path,
        web_dist_dir=dist_dir,
    )
    app = create_app(
        cfg,
        store=store,
        agent_ca=AgentCA.generate(),
        secret_box=SecretBox({"k1": os.urandom(32)}, "k1"),
    )
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://test") as client:
            assert (await client.get("/api/health")).json() == {"status": "ok"}

            missing_api = await client.get("/api/does-not-exist")
            assert missing_api.status_code == 404
            assert missing_api.json() == {"detail": "not found"}

            for method in ("POST", "PUT", "PATCH", "DELETE", "HEAD"):
                resp = await client.request(method, "/api/does-not-exist")
                assert resp.status_code == 404, f"{method} /api/does-not-exist -> {resp.status_code}"

            for backslash_path in ("/api\\does-not-exist", "/api%5cdoes-not-exist"):
                resp = await client.get(backslash_path)
                assert resp.status_code == 404, f"GET {backslash_path!r} -> {resp.status_code}: {resp.text!r}"

            nul_resp = await client.get("/foo%00bar")
            assert nul_resp.status_code == 404

            double_slash_api = await client.get(
                httpx.URL(scheme="https", host="test", path="//api/does-not-exist")
            )
            assert double_slash_api.status_code == 404
            assert double_slash_api.json() == {"detail": "not found"}

            upper_api = await client.get("/API/does-not-exist")
            assert upper_api.status_code == 404
            assert upper_api.json() == {"detail": "not found"}

            api_prefix_route = await client.get("/api-docs")
            assert api_prefix_route.status_code == 200
            assert "certguard-spa" in api_prefix_route.text

            spa_root = await client.get("/")
            assert spa_root.status_code == 200
            assert "certguard-spa" in spa_root.text
            assert spa_root.headers["cache-control"] == "no-cache"

            spa_route = await client.get("/certificates")
            assert spa_route.status_code == 200
            assert "certguard-spa" in spa_route.text

            asset = await client.get("/assets/app.js")
            assert asset.status_code == 200
            assert "immutable" in asset.headers["cache-control"]

            traversal = await client.get("/%2e%2e/secret.txt")
            assert "TOP-SECRET" not in traversal.text
            assert traversal.status_code in {404, 200}
            if traversal.status_code == 200:
                assert "certguard-spa" in traversal.text
    finally:
        await store.dispose()
