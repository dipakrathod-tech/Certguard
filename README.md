# Certguard

Self-hosted TLS certificate lifecycle management that keeps private keys on your Linux servers, isolates DNS credentials to a delegated zone, and rolls back failed reloads automatically.

[![CI](https://github.com/dipakrathod-tech/Certguard/actions/workflows/ci.yml/badge.svg)](https://github.com/dipakrathod-tech/Certguard/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python >=3.12](https://img.shields.io/badge/python-%3E%3D3.12-blue.svg)](pyproject.toml)

## Why Certguard

Managing TLS across multiple Linux servers breaks in four common ways.

- DNS API tokens sit on every server, so one compromise exposes your production zone.
- Silent renewal failures go unnoticed until certificates expire.
- Broken proxy reloads drop traffic or keep serving an old certificate.
- Control planes mark a certificate done before checking what the server actually serves.

Certguard separates issuance from key custody. One controller container manages ACME orders and delegated DNS-01 records. Small agents on target servers generate keys locally and receive signed certificates over outbound mTLS. Each agent validates the proxy configuration, probes the live TLS socket, and rolls back on failure.

## Features

- **Per-server private keys.** Target servers generate domain keys locally and send only CSRs to the controller.
- **No inbound agent ports.** Agents connect outbound over mTLS WebSockets and verify the controller certificate during enrollment.
- **Delegated DNS-01 validation.** One scoped Cloudflare token writes TXT records inside an isolated validation zone, with CAA preflight checks before ordering.
- **ARI-aware renewals.** Polls ACME Renewal Information windows and enforces a 5-certificate per-7-day local rate-limit guard with explicit override.
- **Atomic reloads and rollback.** Swaps immutable release directories atomically, checks the live TLS handshake, and restores the previous release if reload or verification fails.
- **Web dashboard in one container.** Serves a five-view operator UI and SQLite-backed API from a single non-root Docker image.

## Architecture

```mermaid
flowchart LR
    operator["Operator browser"]
    controller["Certguard controller"]
    acme["ACME CA"]
    dns["Delegated DNS-01 zone"]
    agent["Target server agent"]
    proxy["Local TLS service"]

    operator <-->|"HTTPS"| controller
    controller <-->|"Orders and ARI"| acme
    controller <-->|"TXT records"| dns
    agent -->|"Outbound mTLS WebSocket"| controller
    agent -->|"Validate, swap, probe, rollback"| proxy
```

For design tradeoffs and a comparison with Certbot, `acme.sh`, Certimate, Cert Warden, and CertMate, see [Certguard architecture and design choices](docs/explanation/architecture.md).

## Quick start

Build the controller image from the repository root.

```sh
docker build -t certguard:0.1.0 .
```

1. Follow [Deploy the Certguard controller](docs/how-to/deploy-controller.md) to create the master key, run migrations, start the container, and configure safe SQLite backups.
2. Follow [Enroll agents and operate certificates](docs/how-to/enroll-and-operate.md) to configure Cloudflare DNS-01, enroll a target server, and issue a certificate.

For local development setup and test commands, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Limits in `v0.1.0`

Phase 1 is merged on `main`, and `v0.1.0` is not tagged yet.

- No built-in dashboard authentication. Bind the controller to `127.0.0.1` or place it behind an authenticated reverse proxy.
- The `certguard controller` CLI does not instantiate live ACME or ARI clients automatically yet. Wire them into the app before unattended production renewals.
- SQLite is the default database. PostgreSQL support is planned through `DATABASE_URL` but not yet tested.
- Ships with Cloudflare DNS-01, a Python agent, and an nginx adapter. Additional providers, adapters, multi-user RBAC, account key rollover, and a static Go agent are planned after `v0.1.0`.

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
