# Certguard

Certguard is a self-hosted certificate lifecycle management platform for public WebPKI TLS certificates. One Docker container runs the controller, and lightweight agents run on target Linux servers. Domain private keys stay on each target server, target servers open no inbound ports, and each reload ends with a live TLS handshake check and rollback on failure.

## Current status

Phase 1 steps 1 and 2 are complete on `main`. The controller HTTP API, `certguard.agent`, `AgentHub`, Pebble end-to-end integration tests, and the React dashboard are not implemented yet.

| Area | Status | Location |
| :--- | :--- | :--- |
| Protocol contracts and JSON Schema export | Implemented | `src/certguard/protocol/` |
| ORM models, SQLite WAL `Store`, and Alembic migrations (`0001` through `0004`) | Implemented | `src/certguard/controller/db/` |
| `SecretBox` AEAD encryption and `AgentCA` mTLS helpers | Implemented | `src/certguard/controller/crypto.py` |
| `ACMEProvider`, `Rfc8555Client`, `AriClient`, and `RateLimitGate` | Implemented | `src/certguard/controller/acme/` |
| `ChallengeSolver`, `CloudflareDnsSolver`, and CAA preflight | Implemented | `src/certguard/controller/dns/` |
| `IssuanceLoop` and `AriLoop` | Implemented | `src/certguard/controller/loops/` |
| Multi-stage container image | Implemented | `Dockerfile`, `.dockerignore` |
| CLI entry point | Placeholder greeting | `src/certguard/__init__.py` |
| FastAPI endpoints, `AgentHub`, `certguard.agent`, and Pebble tests | Planned (`feat/phase1-agent`) | Not present yet |
| Five-view React dashboard and operator guide | Planned (`feat/phase1-web`) | Not present yet |

Check the current layout with `find src docs -maxdepth 3`.

## Architecture highlights

- **One container and SQLite first.** The MVP runs FastAPI and background `asyncio` loops in one container with SQLite in WAL mode at `sqlite+aiosqlite:////data/app.db`, with SQLAlchemy 2.0 and Alembic supporting a move to PostgreSQL through `DATABASE_URL`.
- **Level-based desired-state sync.** The controller computes `DesiredAgentState` snapshots from durable database rows without an outbox table, and agents reject duplicate or stale commands using the monotonic `deployment_epoch` counter.
- **Per-server keys and outbound mTLS.** Agents generate domain keys locally, enroll once with a single-use `AgentJoinToken`, and connect outbound over mTLS WebSockets with controller certificate verification.
- **CNAME-delegated DNS-01 and ARI.** DNS write access uses a scoped Cloudflare token for an isolated delegated zone, `IssuanceLoop` checks RFC 8659 and RFC 8657 CAA records, and `AriLoop` polls RFC 9773 `renewalInfo` windows within a 5-certificate per-7-day local `RateLimitGate`.
- **Atomic reloads and rollback.** Agents stage keys in `pending/gen-<generation>/`, swap the `current` symlink atomically after config validation, probe the live TLS socket, and roll back to `previous_revision` if reload or verification fails.

## Requirements

- Python 3.12 or newer (`.python-version` pins `3.13`)
- [`uv`](https://docs.astral.sh/uv/) for dependency management and builds

## Local development

Install dependencies, run the CLI stub, and run checks from the repository root.

```sh
uv sync
uv run --offline --no-sync certguard
.venv/bin/ruff check src tests
.venv/bin/mypy src tests
.venv/bin/pytest
```

Run packaged Alembic migrations against a SQLite database with `DATABASE_URL`. Back up an active WAL database with `VACUUM INTO` or the SQLite online backup API rather than `cp`.

```sh
DATABASE_URL=sqlite+aiosqlite:///./app.db .venv/bin/alembic upgrade head
```

## Delivery roadmap

1. `feat/phase1-scaffold` sets the Python floor, schema, crypto helpers, protocol contracts, and Dockerfile. Done.
2. `feat/phase1-acme-dns` adds `Rfc8555Client`, `AriClient`, `RateLimitGate`, CAA preflight, `CloudflareDnsSolver`, `IssuanceLoop`, and `AriLoop`. Done.
3. `feat/phase1-agent` adds `certguard.agent`, `AgentHub`, `sync.py`, and Pebble end-to-end tests. Next.
4. `feat/phase1-web` adds the five dashboard views, operator documentation, and the `v0.1.0` tag.

## Documentation

- [Certguard architecture and design choices](docs/explanation/architecture.md) explains the design tradeoffs and neighboring systems.
- [Certguard technical specification](docs/reference/specification.md) defines schemas, module boundaries, protocol messages, security rules, and locked MVP decisions.
