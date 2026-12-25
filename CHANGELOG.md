# Changelog

This file lists notable changes to Certguard.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

Initial public release of Certguard.

### Added

- Automatic ACME issuance (RFC 8555) and ARI renewal scheduling (RFC 9773) when `CERTGUARD_ACME_DIRECTORY_URL` and `CERTGUARD_ACME_TOS_AGREED=1` are set, with a 5-certificate per-7-day local rate-limit guard and explicit override.
- Delegated Cloudflare DNS-01 validation with RFC 8659 and RFC 8657 CAA preflight checks.
- Standalone Linux agent (`certguard agent enroll` and `certguard agent run`) connecting outbound over mTLS WebSockets with monotonic `deployment_epoch` fencing, live TLS handshake probes, and automatic nginx rollback to the previous revision.
- Five-view React dashboard (**Overview**, **Certificates**, **Servers and agents**, **DNS and providers**, and **Logs and audit**) bundled into the controller image, plus failure webhook alerts.
- Optional `CERTGUARD_ADMIN_TOKEN` dashboard authentication with opaque `__Host-certguard_session` cookie sessions, a sign-in screen, and sidebar **Sign out**.
- Single-container Docker image backed by SQLite in WAL mode, Alembic migrations `0001_initial_schema` through `0005_dashboard_settings_and_override`, and `VACUUM INTO` backups.
- Deployment, enrollment, architecture, and technical specification docs, Apache-2.0 license, security policy, and contribution guides.

### Security

- Private keys stay on target servers, and agents verify the controller certificate with `--ca-cert` or `--pin-spki-sha256` before enrolling over stdin or a mode `0600` token file.
- `SecretBox` encrypts Cloudflare API tokens, failure webhook URLs, the agent CA key envelope, and the ACME account key envelope (`acme-account.key.enc`) using `CERTGUARD_MASTER_KEY`.
- Non-loopback binds fail closed before creating files under `data_dir` unless `CERTGUARD_ADMIN_TOKEN` or `CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD=1` is set. Agent routes (`/api/health`, `/api/agents/enroll`, `/api/agents/reenroll`, and `WS /api/agents/ws`) remain exempt.
- The nginx adapter runs fixed argument arrays without a shell (`shell=False`), and the container runs as the non-root `certguard` user with `/data` set to mode `0700`.

### Known limits

- Dashboard authentication uses one shared `CERTGUARD_ADMIN_TOKEN` with in-memory sessions (max 64, cleared on restart). Multi-user RBAC, OIDC, login rate limiting, and persistent sessions are not included.
- Live ACME and ARI clients start only when `CERTGUARD_ACME_DIRECTORY_URL` is configured.
- Cloudflare is the only built-in DNS-01 provider in `0.1.0`.
- SQLite is the default database. PostgreSQL through `DATABASE_URL` is not yet tested.
