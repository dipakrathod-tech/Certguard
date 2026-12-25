# Certguard

#### Video Demo: https://youtu.be/dMtzx3iQF94

#### Description:

Certguard manages TLS certificate lifecycles across multiple Linux servers. Manual or ad hoc certificate setups break in four common ways:

- DNS API tokens sit on every server, so one compromise exposes the production zone.
- Renewal failures stay silent until certificates expire.
- Broken proxy reloads drop traffic or keep serving stale certificates.
- Control planes mark certificates ready before checking what the server actually serves.

Certguard separates issuance from key custody. One controller container manages ACME orders, delegated DNS-01 TXT records, and ACME Renewal Information checks. Small agents on target servers generate domain private keys locally, receive certificates over outbound mutual TLS, validate proxy configuration, probe the live TLS socket, and roll back on failure.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg" />
    <img alt="Certguard, self-hosted TLS certificate lifecycle management" src="docs/assets/banner-light.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/dipakrathod-tech/Certguard/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/dipakrathod-tech/Certguard/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/License-Apache_2.0-111111?style=flat-square&labelColor=c8f92e" /></a>
  <a href="pyproject.toml"><img alt="Python >=3.12" src="https://img.shields.io/badge/Python-%3E%3D3.12-111111?style=flat-square&labelColor=9be7ff" /></a>
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#dashboard">Dashboard</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#cs50p-files">CS50P files</a> ·
  <a href="#how-to-run">How to run</a> ·
  <a href="#limits-in-v010">Limits</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="#security">Security</a>
</p>

## Features

| Capability | What it does |
| :--- | :--- |
| Per-server private keys | Agents generate domain keys locally and send only CSRs to the controller. |
| Outbound mTLS agents | Target servers open zero inbound ports and verify the controller certificate on enroll. |
| Delegated DNS-01 | One scoped Cloudflare token writes TXT records inside an isolated validation zone, with CAA preflight checks. |
| ARI-aware renewals | Polls ACME Renewal Information windows and enforces a 5-certificate per-7-day local limit with explicit override. |
| Atomic reloads and rollback | Swaps immutable release directories, probes the live TLS handshake, and restores the prior release on failure. |
| Single-container UI | Serves a five-view operator dashboard and SQLite-backed API from one non-root Docker image. |

## Dashboard

The bundled React dashboard displays certificate status, renewals, failed deployments, connected agents, and audit events. These screenshots use seeded sample data.

<p align="center">
  <img src="docs/assets/dashboard-overview.png" alt="Certguard Overview dashboard showing KPIs, activity feed, attention queue, deployment outcomes, and agent status" width="100%" />
</p>
<p align="center"><sub><strong>Overview</strong> displays certificate counts, upcoming renewals, failed deployments, and connected agents.</sub></p>

<p align="center">
  <img src="docs/assets/dashboard-certificates-drawer.png" alt="Certguard Certificates view with detail drawer showing split issuance and deployment pills, lifecycle steps, probe logs, rate-limit bucket, and audit timeline" width="100%" />
</p>
<p align="center"><sub><strong>Certificates</strong> separates issuance status from deployment outcome and shows lifecycle steps alongside rollback probe output.</sub></p>

## Architecture

```mermaid
flowchart LR
    operator["Operator browser"]

    subgraph ctrl["Controller container"]
        api["API and dashboard"]
        acmesvc["Issuance, ARI, and DNS-01"]
        hub["Agent hub"]
        db["SQLite WAL and encrypted secrets"]
        api <--> db
        acmesvc <--> db
        hub <--> db
    end

    acme["ACME CA"]
    dns["Delegated DNS-01 zone"]

    subgraph srv["Target Linux server"]
        agent["Outbound mTLS agent"]
        proxy["Validate, swap, probe, rollback"]
        agent --> proxy
    end

    operator <-->|"HTTPS"| api
    acmesvc <-->|"Orders and ARI"| acme
    acmesvc <-->|"TXT records"| dns
    agent -->|"mTLS WebSocket"| hub
```

Read [Certguard architecture and design choices](docs/explanation/architecture.md) for tradeoffs and a comparison with Certbot, `acme.sh`, Certimate, Cert Warden, and CertMate.

## CS50P files

This `cs50p` branch isolates the CS50P submission files from `main` without altering `src/certguard/`. `project.py` adds `src/` to `sys.path` when `certguard` is not installed as a package, so it runs directly from a fresh checkout. `requirements.txt` mirrors `[project].dependencies` in `pyproject.toml`, while `uv.lock` pins full reproducible environments and `[dependency-groups].dev` holds development tools such as `pytest`.

| Path | Purpose |
| :--- | :--- |
| `project.py` | Root CLI entrypoint and top-level CS50P helper functions |
| `test_project.py` | Unit tests for the four helper functions in `project.py` |
| `requirements.txt` | Runtime pip dependencies mirrored from `pyproject.toml` |
| `src/certguard/` | Core controller, agent, and protocol package |
| `tests/` | Unit, API, and Pebble end-to-end test suite |
| `web/` | React operator dashboard, OpenAPI schema, and built static assets |
| `docs/` | Guides, architecture explanation, specification, and screenshots |
| `scripts/` | Documentation checker, OpenAPI exporter, and TypeScript type generator |
| `alembic.ini` | Alembic migration configuration for SQLite |
| `Dockerfile` | Controller container build with the bundled dashboard |
| `pyproject.toml` | Package metadata, dependency declarations, and `pytest` settings |

`project.py` defines these top-level functions at module scope:

- `resolve_subcommand(argv)` checks that the command is `controller` or `agent` and returns `(command, rest)`, or raises `ValueError`.
- `normalize_probe_host(listen_address)` maps wildcard addresses (`0.0.0.0`, `::`) to loopback hosts and strips IPv6 brackets for local TLS probing.
- `is_loopback_bind(host)` returns `True` only for `localhost` or loopback IP addresses. It rejects zone IDs and wildcard hosts.
- `validate_auth_policy(host, *, admin_token=None, allow_unauthenticated=False)` raises `ValueError` when binding an unauthenticated dashboard to a non-loopback host unless `admin_token` or `allow_unauthenticated=True` is set.
- `main(argv)` passes empty or help invocations straight to `certguard.main()`, validates other commands through `resolve_subcommand()`, and exits with status `2` on invalid commands.

`test_project.py` calls each helper directly with concrete inputs and asserts return values or `ValueError`, with no mocks.

## How to run

### CS50P evaluation

In a Python 3.12 or newer virtual environment at the repository root, install the runtime dependencies and `pytest`, then run the CLI and CS50P tests.

```sh
pip install -r requirements.txt
pip install pytest
python project.py --help
pytest test_project.py
```

To run the full `tests/` suite, install the package and development tools with `uv sync` (or `pip install -e .` plus `[dependency-groups].dev` from `pyproject.toml`), and run `pytest -m "not pebble"` to skip Docker-based Pebble tests.

### Controller deployment

Build the controller image from the repository root:

```sh
docker build -t certguard:0.1.0 .
```

1. Follow [Deploy the Certguard controller](docs/how-to/deploy-controller.md) to generate the master key, run migrations, start the container, and configure SQLite backups.
2. Follow [Enroll agents and operate certificates](docs/how-to/enroll-and-operate.md) to configure Cloudflare DNS-01, enroll a target server, and issue a certificate.

See [CONTRIBUTING.md](CONTRIBUTING.md) for local development checks.

## Limits in `v0.1.0`

- Single shared operator token (`CERTGUARD_ADMIN_TOKEN`) with in-memory sessions. Non-loopback binds fail closed unless you set `CERTGUARD_ADMIN_TOKEN` or opt out with `CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD=1` behind an authenticated reverse proxy. Multi-user RBAC, OIDC, login rate limiting, and persistent sessions are not included.
- Live ACME and ARI clients start automatically only when you set `CERTGUARD_ACME_DIRECTORY_URL`. Registering a new or uncached ACME account requires `CERTGUARD_ACME_TOS_AGREED=1`.
- SQLite is the default database. PostgreSQL support is planned through `DATABASE_URL` but not yet tested.
- Ships with Cloudflare DNS-01, a Python agent, and an nginx adapter. Additional DNS providers, adapters, scoped API keys, account key rollover, and a static Go agent are planned after `v0.1.0`.

## Documentation

| Guide | What it covers |
| :--- | :--- |
| [Deploy the Certguard controller](docs/how-to/deploy-controller.md) | Container deployment, environment variables, and backups |
| [Enroll agents and operate certificates](docs/how-to/enroll-and-operate.md) | DNS-01 setup, agent enrollment, recovery, and release checks |
| [Certguard architecture and design choices](docs/explanation/architecture.md) | Design rationale and tool comparison |
| [Certguard technical specification](docs/reference/specification.md) | Data model, protocol contract, security rules, and roadmap |
| [Changelog](CHANGELOG.md) | Release notes for `v0.1.0` |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Participation follows [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Security

Do not report vulnerabilities in public issues. Read [SECURITY.md](SECURITY.md) and use [GitHub Private Vulnerability Reporting](https://github.com/dipakrathod-tech/Certguard/security/advisories/new).

## License

Certguard is licensed under the Apache License 2.0. See [LICENSE](LICENSE).
