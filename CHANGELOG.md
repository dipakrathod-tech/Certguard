# Changelog

This file lists all notable changes to Certguard.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

No `v0.1.0` tag or release exists yet. This section tracks the initial `main` implementation and open-source readiness changes.

### Added

- Shared controller and agent protocol contracts with JSON Schema export.
- SQLite WAL database storage with SQLAlchemy 2.0 async support and Alembic migrations `0001_initial_schema` through `0005_dashboard_settings_and_override`.
- At-rest AEAD encryption and internal agent CA helpers for agent mTLS certificates.
- ACME RFC 8555 issuance, RFC 9773 ACME Renewal Information (ARI) polling, and a local 5-certificate per-7-day rate-limit guard with explicit override support.
- Delegated DNS-01 validation through Cloudflare and RFC 8659 and RFC 8657 CAA preflight checks.
- Background issuance and ARI renewal scheduling loops.
- Derived certificate status tracking and failure webhook notifications.
- Standalone Linux agent CLI (`certguard agent enroll` and `certguard agent run`) with local state storage and live TLS handshake probes.
- Outbound mTLS WebSocket desired-state sync with monotonic `deployment_epoch` fencing and automatic nginx rollback to the previous revision.
- Controller HTTP and WebSocket APIs for agent management, dashboard operations, provider settings, and bundled static dashboard hosting.
- Five-view React dashboard (**Overview**, **Certificates**, **Servers and agents**, **DNS and providers**, and **Logs and audit**).
- OpenAPI schema export, TypeScript type generation, and Markdown documentation checks.
- Four-stage `Dockerfile` (`uv`, `web-builder`, `builder`, and `runtime`) and `.dockerignore`.
- End-to-end integration tests against Docker Pebble.
- Deployment, enrollment, architecture, and technical specification documentation.
- Apache License 2.0, governance policies (`SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `CHANGELOG.md`), GitHub templates, CI workflow, and package metadata.

### Security

- Agents generate domain private keys on the target server and connect outbound over mTLS WebSockets.
- Agents verify the controller certificate with `--ca-cert` or `--pin-spki-sha256`.
- `certguard agent enroll` reads single-use join tokens from `--token-stdin` or `--token-file` instead of command-line arguments.
- AEAD encryption protects Cloudflare API tokens, failure webhook URLs, and the agent CA private key envelope at rest with `CERTGUARD_MASTER_KEY`.
- The nginx adapter runs fixed argument arrays without a shell (`shell=False`).
- The `runtime` container stage runs as the non-root `certguard` user and sets `/data` to mode `0700`.

### Known limits

- Dashboard API endpoints do not include built-in operator authentication in `0.1.0`. Bind `CERTGUARD_HOST` or the published port to `127.0.0.1`, or place the controller behind an authenticated reverse proxy.
- `certguard controller` calls `create_app(config)` without attaching live ACME (RFC 8555) or ARI (RFC 9773) clients automatically.
