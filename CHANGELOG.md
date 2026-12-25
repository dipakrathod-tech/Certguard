# Changelog

This file lists all notable changes to Certguard.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

Initial public release of Certguard.

### Added

- Shared controller and agent protocol contracts with JSON Schema export.
- SQLite WAL database storage with SQLAlchemy 2.0 async support and Alembic migrations `0001_initial_schema` through `0005_dashboard_settings_and_override`.
- At-rest AEAD encryption and internal agent CA helpers for agent mTLS certificates.
- ACME RFC 8555 issuance, RFC 9773 ACME Renewal Information (ARI) polling, and a local 5-certificate per-7-day rate-limit guard with explicit override support.
- Delegated DNS-01 validation through Cloudflare and RFC 8659 and RFC 8657 CAA preflight checks.
- Automatic ACME (`Rfc8555Client`) and ARI (`AriClient`) startup wiring when `CERTGUARD_ACME_DIRECTORY_URL` is set, with encrypted ECDSA P-256 account key storage (`acme-account.key.enc`), cached registration metadata (`acme-account.json`), explicit `CERTGUARD_ACME_TOS_AGREED=1` opt-in, and end-to-end Docker Pebble CLI verification.
- Optional `CERTGUARD_ADMIN_TOKEN` dashboard authentication with `__Host-certguard_session` opaque cookie sessions (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, in-memory SHA-256 hashes), sign-in screen, sidebar **Sign out**, and fail-closed startup on non-loopback binds.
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
- AEAD encryption protects Cloudflare API tokens, failure webhook URLs, the agent CA private key envelope, and the ACME account key envelope at rest with `CERTGUARD_MASTER_KEY`.
- Non-loopback controller binds fail closed before creating files under `data_dir` unless `CERTGUARD_ADMIN_TOKEN` or `CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD=1` is set. Agent routes (`/api/health`, `/api/agents/enroll`, `/api/agents/reenroll`, and `WS /api/agents/ws`) remain exempt from operator session checks.
- The nginx adapter runs fixed argument arrays without a shell (`shell=False`).
- The `runtime` container stage runs as the non-root `certguard` user and sets `/data` to mode `0700`.

### Known limits

- Operator authentication supports one shared `CERTGUARD_ADMIN_TOKEN` with in-memory sessions (max 64, cleared on restart). Multi-user RBAC, OIDC, login rate limiting, and DB-backed sessions are planned after `0.1.0`.
- `certguard controller` activates live ACME and ARI clients only when `CERTGUARD_ACME_DIRECTORY_URL` is set.
- Cloudflare is the only built-in DNS-01 provider in `0.1.0`.
- SQLite is the default database. PostgreSQL through `DATABASE_URL` is not yet tested.
