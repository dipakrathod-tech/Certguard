# Changelog

All notable changes to Certguard are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

No `v0.1.0` tag or release has been published yet. This section tracks the Phase 1 implementation on `main` and current open-source readiness work.

### Added

- Protocol contracts and JSON Schema export in `src/certguard/protocol/`.
- SQLAlchemy 2.0 ORM models, SQLite WAL `Store`, and Alembic migrations `0001_initial_schema` through `0005_dashboard_settings_and_override` in `src/certguard/controller/db/`.
- `SecretBox` AEAD encryption and `AgentCA` mTLS certificate helpers in `src/certguard/controller/crypto.py`.
- `ACMEProvider`, `Rfc8555Client`, `AriClient` (RFC 9773), and a 5-certificate per-7-day local `RateLimitGate` in `src/certguard/controller/acme/`.
- `ChallengeSolver`, `CloudflareDnsSolver`, and RFC 8659 and RFC 8657 CAA preflight checks in `src/certguard/controller/dns/`.
- `IssuanceLoop` and `AriLoop` background loops in `src/certguard/controller/loops/`.
- Pure state projections in `src/certguard/controller/projections.py` and failure webhook notifications in `src/certguard/controller/notify.py`.
- Standalone agent runtime (`certguard agent enroll` and `certguard agent run`), `InstanceStore`, live TLS handshake probe, `NginxAdapter`, `AgentHub`, desired-state sync, monotonic `deployment_epoch` fencing, and mTLS API in `src/certguard/agent/`, `src/certguard/controller/agents/`, and `src/certguard/controller/api/agents.py`.
- Dashboard API, provider settings API, and SPA static serving for `dist/` in `src/certguard/controller/api/dashboard.py`, `src/certguard/controller/api/providers.py`, and `src/certguard/controller/app.py`.
- Five-view React dashboard (`OverviewView`, `CertificatesView`, `AgentsView`, `ProvidersView`, and `AuditLogsView`) in `web/`.
- OpenAPI and TypeScript DTO generators in `scripts/export_openapi.py` and `scripts/gen_ts_types.py`, plus the documentation checker in `scripts/check_docs.py`.
- Four-stage `Dockerfile` (`uv`, `web-builder`, `builder`, and `runtime`) and `.dockerignore`.
- Pebble end-to-end integration tests in `tests/e2e/` (`docker-compose.pebble.yml`, `pebble_harness.py`, and `test_pebble_e2e.py`).
- Deployment, enrollment, architecture, and specification documentation in `docs/`.
- Apache License 2.0, governance files (`SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `CHANGELOG.md`), GitHub issue and pull request templates, GitHub Actions CI workflow (`.github/workflows/ci.yml`), and package metadata in `pyproject.toml`.

### Security

- Agents generate domain private keys locally and connect outbound over mTLS WebSockets with `--ca-cert` or `--pin-spki-sha256` controller verification.
- `certguard agent enroll` reads single-use join tokens from `--token-stdin` or `--token-file` instead of command-line arguments.
- `SecretBox` encrypts Cloudflare API tokens, webhook URLs, and the `AgentCA` private key envelope at rest using `CERTGUARD_MASTER_KEY`.
- `NginxAdapter` runs fixed argument arrays through `asyncio.create_subprocess_exec` without a shell.
- The `runtime` container stage runs as the non-root `certguard` user with `/data` at mode `0700`.

### Known limits

- Dashboard API endpoints do not include built-in operator authentication in `0.1.0`. Bind to `127.0.0.1` or place the controller behind an authenticated reverse proxy.
- `certguard controller` calls `create_app(config)` without instantiating `Rfc8555Client` or `AriClient` automatically.
