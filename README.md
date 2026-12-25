# Certguard

Certguard is a self-hosted certificate lifecycle management platform that keeps domain private keys on target Linux servers, isolates DNS-01 credentials to a delegated zone on one controller container, and verifies every reload with a live TLS handshake probe and automatic rollback.

[![CI](https://github.com/dipakrathod-tech/Certguard/actions/workflows/ci.yml/badge.svg)](https://github.com/dipakrathod-tech/Certguard/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python >=3.12](https://img.shields.io/badge/python-%3E%3D3.12-blue.svg)](pyproject.toml)

[Why Certguard](#why-certguard) | [Architecture](#architecture) | [Quick start](#quick-start) | [Known limits in v0.1.0](#known-limits-in-v010) | [Documentation](#documentation) | [Contributing](#contributing) | [Security](#security) | [License](#license)

## Why Certguard

Running TLS across multiple Linux servers creates four recurring failure modes.

- Storing DNS API tokens on every target server exposes the production DNS zone if one host is compromised.
- Silent renewal failures leave certificates to expire unnoticed until clients hit handshake errors.
- Broken proxy reloads can drop traffic or keep an older certificate active in draining workers.
- Controllers often mark issuance complete before checking whether the target server serves the new certificate.

Certguard addresses all four gaps with one controller container and outbound mTLS agents. Read [Certguard architecture and design choices](docs/explanation/architecture.md) for the tradeoffs and a comparison with neighboring tools.

## Key capabilities

All four Phase 1 workstreams are implemented and merged on `main`.

- **Protocol contract (`src/certguard/protocol/`).** Defines versioned `DesiredAgentState`, `CsrSubmitted`, and `DeploymentReported` dataclasses with error codes and JSON Schema export tests.
- **Database and migrations (`src/certguard/controller/db/`).** Uses SQLAlchemy 2.0 async with SQLite WAL mode, `BEGIN IMMEDIATE` writes serialized through one `asyncio.Lock`, and Alembic migrations `0001` through `0005`.
- **Encryption and agent PKI (`src/certguard/controller/crypto.py`).** Encrypts stored secrets with `SecretBox` AEAD envelopes and manages an internal `AgentCA` for mTLS enrollment, renewal, and revocation sweeps.
- **ACME, ARI, and rate limits (`src/certguard/controller/acme/`).** Provides `Rfc8555Client` behind `ACMEProvider`, `AriClient` for RFC 9773 `renewalInfo` windows, and `RateLimitGate` enforcing 5 certificates per exact identifier set every 7 days unless ARI-exempt or overridden.
- **Delegated DNS-01 and CAA (`src/certguard/controller/dns/`).** Implements `CloudflareDnsSolver` additive TXT record management for isolated delegated zones and RFC 8659 and RFC 8657 CAA preflight checks.
- **Reconciliation and sync (`src/certguard/controller/loops/`, `src/certguard/controller/agents/`).** Runs `IssuanceLoop`, `AriLoop`, and `AgentHub` for level-based desired-state sync fenced by `deployment_epoch` without an outbox table.
- **Target server agent (`src/certguard/agent/`).** Supports `--token-stdin` enrollment with controller certificate or SPKI SHA-256 pinning, local key generation under `pending/gen-<generation>/`, atomic `current` symlink swaps, `NginxAdapter`, `probe_tls` live verification, and rollback to `previous_revision`.
- **Dashboard API and UI (`src/certguard/controller/api/`, `web/`).** Serves REST endpoints, failure webhooks, and a five-view React dashboard (**Overview**, **Certificates**, **Servers and agents**, **DNS and providers**, and **Logs and audit**) from `CERTGUARD_WEB_DIST_DIR`.
- **Packaging and tests (`Dockerfile`, `scripts/`, `tests/`).** Ships a four-stage Docker image (`uv`, `web-builder`, `builder`, `runtime`) running as the non-root `certguard` user with `/data` at mode `0700`, OpenAPI and TypeScript DTO generators, and Pebble end-to-end tests in `tests/e2e/test_pebble_e2e.py`.

## Architecture

One container runs the FastAPI API, the compiled React dashboard, the background loops, and SQLite in WAL mode. Agents initiate outbound mTLS WebSocket connections from target Linux servers.

```mermaid
flowchart LR
    browser["Operator browser"]
    subgraph ctrl["Controller container"]
        api["FastAPI and React dist/"]
        loops["IssuanceLoop and AriLoop"]
        hub["AgentHub"]
        db["SQLite WAL and SecretBox"]
    end
    acme["ACME CA"]
    cf["Cloudflare delegated DNS-01 zone"]
    subgraph target["Target Linux server"]
        agent["Outbound mTLS WebSocket agent"]
        deploy["Local key in pending/, atomic current symlink swap, nginx -t, reload, and tls_probe rollback"]
    end
    browser <-->|"HTTPS"| api
    api <--> db
    loops <--> db
    hub <--> db
    loops <-->|"ACME and ARI"| acme
    loops <-->|"TXT records"| cf
    agent -->|"Outbound mTLS WebSocket"| hub
    agent --> deploy
```

- Domain private keys stay on each target server through CSR submission and never reach the controller.
- DNS write credentials stay on the controller and target an isolated CNAME-delegated validation zone.
- Target servers open no inbound ports to the controller and verify the controller TLS certificate during enrollment.
- Each deployment writes an immutable revision directory, swaps `current` atomically, probes the live TLS socket, and rolls back to `previous_revision` if reload or verification fails.

## Quick start

### Container image

Build the four-stage image from the repository root.

```sh
docker build -t certguard:0.1.0 .
```

Follow [Deploy the Certguard controller](docs/how-to/deploy-controller.md) to generate the `SecretBox` master key, run Alembic migrations, start the container, and back up SQLite safely with `VACUUM INTO`. Then follow [Enroll agents and operate certificates](docs/how-to/enroll-and-operate.md) to configure Cloudflare DNS-01, enroll a target Linux server with `--token-stdin`, and issue a certificate.

### Local development and verification

Install Python 3.12 or newer (`.python-version` pins `3.13`), [`uv`](https://docs.astral.sh/uv/), and `pnpm`, then run these checks from the repository root.

```sh
uv sync
.venv/bin/ruff check src tests scripts
.venv/bin/mypy src tests scripts
.venv/bin/pytest -m "not pebble"
CERTGUARD_PEBBLE_E2E=1 .venv/bin/pytest -v -m pebble
.venv/bin/python scripts/export_openapi.py --check
.venv/bin/python scripts/gen_ts_types.py --check
.venv/bin/python scripts/check_docs.py
pnpm --dir web install --frozen-lockfile
pnpm --dir web run typecheck
pnpm --dir web run build
```

Run Alembic migrations against a local SQLite database with `DATABASE_URL`. Back up an active WAL database with `VACUUM INTO` or the SQLite online backup API instead of `cp`.

```sh
DATABASE_URL=sqlite+aiosqlite:///./app.db .venv/bin/alembic upgrade head
```

## Known limits in `v0.1.0`

All four Phase 1 workstreams are merged on `main`, and the `v0.1.0` Git tag is not yet created. Review these limits before running Certguard in production.

| Area | Current limit in `v0.1.0` | Mitigation or status |
| :--- | :--- | :--- |
| Dashboard authentication | No built-in multi-user authentication or RBAC | Bind the controller port to `127.0.0.1` or place it behind an authenticated reverse proxy |
| CLI ACME wiring | `certguard controller` calls `create_app(config)` without instantiating `Rfc8555Client` or `AriClient` | Pass live ACME and ARI client instances into `create_app()` before unattended production renewals |
| Database backend | SQLite WAL single-writer default | PostgreSQL through `DATABASE_URL` is designed into SQLAlchemy and Alembic but not yet tested |
| Target agent and proxy | Python agent only, with `NginxAdapter` only | Additional proxy adapters and a static Go agent are planned for Phase 2 |
| DNS-01 provider | Cloudflare DNS-01 only | Additional DNS solvers are planned for Phase 2 |
| CI coverage | CI does not run real `nginx`, live Cloudflare API calls, or Let's Encrypt staging | End-to-end tests validate flows against Docker Pebble and a local TLS server |

## Roadmap

### Phase 1 (merged on `main`)

1. `feat/phase1-scaffold` established the Python 3.12 floor, database schema, `SecretBox`, `AgentCA`, protocol contracts, and Dockerfile.
2. `feat/phase1-acme-dns` added `Rfc8555Client`, `AriClient`, `RateLimitGate`, CAA preflight, `CloudflareDnsSolver`, `IssuanceLoop`, and `AriLoop`.
3. `feat/phase1-agent` added `certguard.agent`, `AgentHub`, `sync.py`, and Pebble end-to-end tests.
4. `feat/phase1-web` added the dashboard API, SPA `dist/` serving, five React views, the four-stage `Dockerfile`, and operator guides.

### Phase 2 (planned post-MVP)

- Static Go agent binary generated from the `certguard.protocol` JSON Schema contract.
- ACME account key rollover (`rollover_account_key`).
- Opt-in shared key distribution groups for multi-server deployments.
- Deployment adapters for Caddy, Apache, HAProxy, Docker, and Kubernetes.
- DNS solvers for AWS Route 53, DigitalOcean, Google Cloud DNS, and `dns-persist-01` after RFC publication.
- Additional CAs including ZeroSSL, Google Public CA, and private ACME CAs.
- Multi-user RBAC, expanded CLI tooling, and optional multi-controller high availability on PostgreSQL.

## Documentation

| Document | Purpose |
| :--- | :--- |
| [Deploy the Certguard controller](docs/how-to/deploy-controller.md) | Single-container Docker deployment, TLS setup, `CERTGUARD_WEB_DIST_DIR`, `SecretBox` key backup, and `VACUUM INTO` backups |
| [Enroll agents and operate certificates](docs/how-to/enroll-and-operate.md) | Cloudflare DNS-01 configuration, `--token-stdin` enrollment, CAA checks, rollback recovery, and `v0.1.0` tagging |
| [Certguard architecture and design choices](docs/explanation/architecture.md) | Design rationale, failure-mode tradeoffs, and comparison with neighboring tools |
| [Certguard technical specification](docs/reference/specification.md) | Repository layout, module boundaries, database schema, protocol messages, security rules, and locked MVP decisions |
| [Changelog](CHANGELOG.md) | Release history and changes prepared for `v0.1.0` |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Participation in this repository follows [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Security

Do not include personal email addresses or vulnerability details in public issues. Read [SECURITY.md](SECURITY.md) and report vulnerabilities privately through [GitHub Private Vulnerability Reporting](https://github.com/dipakrathod-tech/Certguard/security/advisories/new).

## License

Certguard is licensed under the Apache License 2.0. See [LICENSE](LICENSE) for the full text.
