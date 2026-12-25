from __future__ import annotations

import os
import re
import shutil
import sqlite3
import subprocess
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = REPO_ROOT / "Dockerfile"
DOCKERIGNORE = REPO_ROOT / ".dockerignore"
ALEMBIC_INI = REPO_ROOT / "alembic.ini"

EXPECTED_TABLES = {
    "certificate_policies",
    "agents",
    "agent_join_tokens",
    "server_certificate_instances",
    "certificate_requests",
    "orders",
    "challenges",
    "issued_certs",
    "rate_limit_buckets",
    "audit_logs",
    "controller_settings",
}


def _parse_dockerfile_instructions(text: str) -> list[tuple[str, str]]:
    logical_lines: list[str] = []
    buffer = ""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
        else:
            logical_lines.append((buffer + stripped).strip())
            buffer = ""
    if buffer:
        logical_lines.append(buffer.strip())

    instructions: list[tuple[str, str]] = []
    for line in logical_lines:
        keyword, _, rest = line.partition(" ")
        instructions.append((keyword.upper(), rest.strip()))
    return instructions


def _split_stages(
    instructions: list[tuple[str, str]],
) -> tuple[list[tuple[str, str]], dict[str, tuple[str, list[tuple[str, str]]]]]:
    preamble: list[tuple[str, str]] = []
    stages: dict[str, tuple[str, list[tuple[str, str]]]] = {}
    current_name: str | None = None

    for keyword, value in instructions:
        if keyword == "FROM":
            match = re.fullmatch(r"(\S+)\s+AS\s+(\S+)", value, flags=re.IGNORECASE)
            assert match is not None, f"Expected named stage in FROM instruction: {value!r}"
            image, name = match.group(1), match.group(2)
            current_name = name
            stages[name] = (image, [])
        elif current_name is None:
            preamble.append((keyword, value))
        else:
            stages[current_name][1].append((keyword, value))

    return preamble, stages


def _parse_env(stage_instructions: list[tuple[str, str]]) -> dict[str, str]:
    values: dict[str, str] = {}
    for keyword, value in stage_instructions:
        if keyword != "ENV":
            continue
        for match in re.finditer(r'([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"]*)"|(\S+))', value):
            key = match.group(1)
            val = match.group(2) if match.group(2) is not None else match.group(3)
            values[key] = val
    return values


def _dockerignore_entries() -> set[str]:
    return {
        line.strip()
        for line in DOCKERIGNORE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }


def test_dockerfile_defines_hardened_multistage_build() -> None:
    instructions = _parse_dockerfile_instructions(DOCKERFILE.read_text(encoding="utf-8"))
    preamble, stages = _split_stages(instructions)

    assert ("ARG", "UV_VERSION=0.13.10") in preamble
    assert ("ARG", "PNPM_VERSION=12.30.1") in preamble
    assert list(stages.keys()) == ["uv", "web-builder", "builder", "runtime"]

    uv_image, _ = stages["uv"]
    assert uv_image == "ghcr.io/astral-sh/uv:${UV_VERSION}"

    web_image, web_ops = stages["web-builder"]
    assert web_image == "node:24-slim"
    assert ("RUN", "pnpm install --frozen-lockfile") in web_ops
    assert ("RUN", "pnpm build") in web_ops

    builder_image, builder_ops = stages["builder"]
    assert builder_image == "python:3.13-slim"
    builder_env = _parse_env(builder_ops)
    assert builder_env["UV_PYTHON_DOWNLOADS"] == "never"
    assert builder_env["UV_COMPILE_BYTECODE"] == "1"
    assert builder_env["UV_LINK_MODE"] == "copy"
    assert builder_env["UV_NO_CACHE"] == "1"
    assert builder_env["UV_PYTHON"] == "/usr/local/bin/python3"

    builder_copies = [val for kw, val in builder_ops if kw == "COPY"]
    assert "--from=uv /uv /bin/uv" in builder_copies

    dep_sync_op_idx = builder_ops.index(("RUN", "uv sync --locked --no-dev --no-install-project"))
    src_copy_idx = next(
        idx for idx, (kw, val) in enumerate(builder_ops) if kw == "COPY" and "src" in val.split()
    )
    project_sync_op_idx = builder_ops.index(("RUN", "uv sync --locked --no-dev --no-editable"))
    assert dep_sync_op_idx < src_copy_idx < project_sync_op_idx

    runtime_image, runtime_ops = stages["runtime"]
    assert runtime_image == "python:3.13-slim"
    runtime_env = _parse_env(runtime_ops)
    assert runtime_env["DATABASE_URL"] == "sqlite+aiosqlite:////data/app.db"
    assert runtime_env["CERTGUARD_WEB_DIST_DIR"] == "/app/web/dist"
    assert runtime_env["PATH"] == "/app/.venv/bin:$PATH"
    assert runtime_env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert runtime_env["PYTHONUNBUFFERED"] == "1"

    runtime_copies = [val for kw, val in runtime_ops if kw == "COPY"]
    assert runtime_copies == [
        "--from=builder /app/.venv /app/.venv",
        "--from=web-builder /web/dist /app/web/dist",
        "alembic.ini /app/alembic.ini",
    ]

    runtime_runs = " ".join(val for kw, val in runtime_ops if kw == "RUN")
    assert "groupadd --system certguard" in runtime_runs
    assert "useradd --system --gid certguard --no-create-home --shell /usr/sbin/nologin certguard" in runtime_runs
    assert "chown certguard:certguard /data" in runtime_runs
    assert "chmod 0700 /data" in runtime_runs

    assert ("VOLUME", '["/data"]') in runtime_ops
    assert ("USER", "certguard") in runtime_ops
    assert ("ENTRYPOINT", '["certguard"]') in runtime_ops


def test_dockerignore_excludes_secrets_dev_files_and_keeps_build_inputs() -> None:
    entries = _dockerignore_entries()
    required = {
        ".git",
        ".gitignore",
        ".venv",
        ".agents",
        "skills-lock.json",
        "tests",
        "docs",
        "**/__pycache__",
        "**/*.py[oc]",
        "**/*.egg-info",
        "build",
        "dist",
        "wheels",
        "web/node_modules",
        "web/dist",
        "web/.pnpm-store",
        "**/*.db",
        "**/*.db-wal",
        "**/*.db-shm",
        "**/.env",
        "**/.env.*",
        "**/*.key",
        "**/*.pem",
    }
    missing = required - entries
    assert missing == set(), f"Missing .dockerignore exclusions: {sorted(missing)}"

    build_inputs = {"pyproject.toml", "uv.lock", "README.md", ".python-version", "src", "alembic.ini"}
    assert entries.isdisjoint(build_inputs)


def test_alembic_cli_runs_from_isolated_dir_without_src(tmp_path: Path) -> None:
    copied_ini = tmp_path / "alembic.ini"
    shutil.copyfile(ALEMBIC_INI, copied_ini)
    db_path = tmp_path / "app.db"
    alembic_bin = str(Path(sys.executable).with_name("alembic"))

    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_path}"

    upgrade = subprocess.run(
        [alembic_bin, "-c", str(copied_ini), "upgrade", "head"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert upgrade.returncode == 0, upgrade.stderr

    with sqlite3.connect(db_path) as conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name != 'alembic_version'"
            ).fetchall()
        }
    assert tables == EXPECTED_TABLES

    downgrade = subprocess.run(
        [alembic_bin, "-c", str(copied_ini), "downgrade", "base"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert downgrade.returncode == 0, downgrade.stderr

    with sqlite3.connect(db_path) as conn:
        remaining = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name != 'alembic_version'"
            ).fetchall()
        }
    assert remaining == set()


def test_wheel_packages_alembic_migrations(tmp_path: Path) -> None:
    result = subprocess.run(
        ["uv", "build", "--wheel", "--offline", "--out-dir", str(tmp_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr

    wheels = list(tmp_path.glob("certguard-*.whl"))
    assert len(wheels) == 1

    with zipfile.ZipFile(wheels[0]) as archive:
        names = set(archive.namelist())

    expected_members = {
        "certguard/controller/db/migrations/env.py",
        "certguard/controller/db/migrations/script.py.mako",
        "certguard/controller/db/migrations/versions/0001_initial_schema.py",
    }
    assert expected_members.issubset(names)
