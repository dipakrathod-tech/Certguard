# Certguard technical specification

This reference defines the components, module boundaries, data model, protocol messages, target server layout, security rules, dashboard views, roadmap, and locked MVP decisions for Certguard. For the reasoning behind each design choice, read [Certguard architecture and design choices](../explanation/architecture.md).

## Repository state and git workflow

All four Phase 1 workstreams are implemented and merged on `main`, ready for `v0.1.0` tagging. Never commit feature work directly to `main`. Create a new branch from `main` for each change.

| Path or state | Current state on `main` |
| :--- | :--- |
| `pyproject.toml` | Package `certguard` `0.1.0`, `requires-python = ">=3.12"`, runtime and dev dependencies, `pebble` pytest marker, and `certguard` console script |
| `uv.lock` | Lockfile for `certguard` `0.1.0` |
| `src/certguard/__init__.py` | `argparse` CLI dispatching `certguard controller` and `certguard agent` (`enroll`, `run`) |
| `src/certguard/protocol/` | Pure protocol dataclasses and error codes with JSON Schema export tests |
| `src/certguard/controller/` | FastAPI app, `ControllerConfig`, `SecretBox`, `AgentCA`, SQLAlchemy models, SQLite WAL `Store`, Alembic migrations `0001` through `0005`, `Rfc8555Client`, `AriClient`, `RateLimitGate`, `CloudflareDnsSolver`, CAA preflight, `IssuanceLoop`, `AriLoop`, `AgentHub`, `sync.py`, API routers, projections, and webhook notifier |
| `src/certguard/agent/` | `AgentRunner`, TLS-pinned enrollment, atomic `state.json`, `tls_probe.py`, and `NginxAdapter` |
| `web/` | Five-view React, TypeScript, Tailwind CSS, and shadcn/ui dashboard with generated `web/src/lib/schema.d.ts` |
| `scripts/` | `export_openapi.py`, `gen_ts_types.py`, and `check_docs.py` |
| `tests/` | Unit tests and Pebble end-to-end tests in `tests/e2e/test_pebble_e2e.py` |
| `Dockerfile` and `.dockerignore` | Four-stage container image (`uv`, `web-builder`, `builder`, `runtime`) setting `CERTGUARD_WEB_DIST_DIR=/app/web/dist` |
| `README.md` | Project overview, Mermaid architecture diagram, quick start, known limits in `v0.1.0`, and documentation links |
| `docs/how-to/` | Operator guides (`deploy-controller.md` and `enroll-and-operate.md`) |
| `docs/explanation/architecture.md` | Architecture explanation document |
| `docs/reference/specification.md` | Technical specification document |

Verify repository layout with `find src docs scripts -maxdepth 3` and branch history with `git log --oneline --decorate --all`.

## Runtime stack and storage

The default deployment runs in one Docker container.

| Layer | MVP choice | Post-MVP option |
| :--- | :--- | :--- |
| Python target | `requires-python = ">=3.12"` (targeting Python 3.12 and 3.13 wheels) | Same |
| Controller backend | Python with FastAPI and `asyncio` | Multi-controller deployment with PostgreSQL |
| Frontend | React, TypeScript, Tailwind CSS, and shadcn/ui built with Vite into `dist/` | Same static bundle served by FastAPI |
| Background loops | `IssuanceLoop`, `AriLoop`, and `AgentHub` inside FastAPI lifespan | Leader-elected or PostgreSQL-backed workers |
| Database | SQLite WAL at `sqlite+aiosqlite:////data/app.db` | PostgreSQL through `DATABASE_URL` (`postgresql+asyncpg://`) |
| ORM and migrations | SQLAlchemy 2.0 async with Alembic | Same |
| ACME client library | `Rfc8555Client` (`rfc8555.py`) behind `ACMEProvider` on `httpx` and `cryptography` | Additional CAs (ZeroSSL, Google Public CA, and private ACME CAs) |
| ARI client | Separate `httpx` helper for RFC 9773 | Same behind `ACMEProvider` |
| Agent runtime | Python with `asyncio` | Static Go binary using the same JSON Schema contract |

Estimated idle memory is 60 to 100 MB RAM in one-container SQLite mode and 150 to 220 MB RAM in two-container PostgreSQL mode. Actual usage varies with worker count and load.

### SQLite concurrency and backup requirements

- Open write transactions with `BEGIN IMMEDIATE` inside `Store.write()`.
- Set a SQLite `busy_timeout` so brief writer overlap waits instead of failing with `SQLITE_BUSY`.
- Serialize SQLite writes through one `asyncio.Lock`.
- Never execute ACME, DNS, ARI, or WebSocket network calls inside `Store.write()`. Follow `claim`, network call, then `persist`.
- Back up `app.db` with the SQLite online backup API or `VACUUM INTO`. Do not run `cp` on an active WAL database.
- Back up the master encryption key separately from `app.db`. Losing the master key makes encrypted ACME account keys and DNS tokens unrecoverable.

## Module boundaries

`certguard.protocol` and `certguard.agent` must not import SQLAlchemy, FastAPI, or `aiosqlite`. `certguard.protocol` exports the JSON Schema consumed by the future Go agent.

```text
src/certguard/
	protocol/
		messages.py
		errors.py
	controller/
		app.py
		config.py
		crypto.py
		db/
			models.py
			store.py
			migrations/
		acme/
			provider.py
			rfc8555.py
			ari.py
			ratelimit.py
		dns/
			solver.py
			cloudflare.py
			caa.py
		loops/
			issuance.py
			ari.py
		agents/
			hub.py
			sync.py
		api/
		notify.py
	agent/
		main.py
		client.py
		state.py
		tls_probe.py
		adapters/
			base.py
			nginx.py
web/
```

`tls_probe.py` sits outside `adapters/`. Every future service adapter reuses the same probe and implements only `validate`, `reload`, and optional `key_group`.

## Data model

Each fact has one owning table. `OutboxMessage` does not exist in this design. Instance issuance status is derived from the latest `CertificateRequest`, `Order`, and `Challenge` rows.

| Entity | Single owner of | Key fields |
| :--- | :--- | :--- |
| `CertificatePolicy` | Operator intent for one certificate set | `id`, sorted `identifiers`, `ca_environment`, `challenge_method` (`dns-01`), `delegated_cname_target`, `key_algorithm` (`ecdsa-p256`), `rekey` (`true`), `caa_check_enabled` |
| `Agent` | Registered target server identity | `id`, `hostname`, `mtls_fingerprint`, `cert_not_after`, `revoked_at`, `last_heartbeat_at`, `supported_adapters` |
| `AgentJoinToken` | Single-use bootstrap credential | `id`, `token_hash`, `expires_at`, `consumed_at`, `bound_agent_id` |
| `ServerCertificateInstance` | Agent binding, monotonic counters, and observed convergence | `id`, `policy_id`, `agent_id`, `desired_generation`, `deployment_epoch`, `observed_generation`, `observed_revision`, `last_attempted_epoch`, `observed_fingerprint_sha256`, `last_error`, `listen_address`, `listen_port`, `sni_hostname`, `adapter` |
| `CertificateRequest` | One CSR submission tied to an agent session | `id`, `instance_id`, `generation`, `csr_pem`, `public_key_spki_sha256`, `submitted_by_agent_id`, `rate_limit_override_granted_at`, `rate_limit_override_actor`, `created_at` |
| `Order` | One immutable ACME order at the CA | `id`, `request_id`, `order_url`, `status`, `replaces_cert_id`, `expires_at`, `certificate_chain_pem`, `created_at` |
| `Challenge` | One domain validation task inside an `Order` | `id`, `order_id`, `identifier`, `challenge_type`, `token`, `dns_record_name`, `dns_record_value`, `status`, `last_error` |
| `IssuedCert` | Active certificate metadata, provenance, and ARI state | `id`, `instance_id`, `order_id`, `cert_id`, `leaf_fingerprint_sha256`, `not_after`, `fullchain_pem`, `ari_next_check_at`, `ari_window_start`, `ari_window_end`, `ari_retry_after`, `ari_explanation_url`, `ca_environment`, `account_url`, `ari_replace_attempted_at`, `ari_replace_rejected_at` |
| `RateLimitBucket` | Per-identifier issuance accounting | `id`, `identifiers_hash`, `ca_environment`, `issued_at`, `order_id`, `request_id`, `replaces_cert_id`, `ari_exempt`, `operator_override` |
| `AuditLog` | Immutable history of state transitions and checks | `id`, `actor`, `entity_type`, `entity_id`, `event_type`, `detail_json`, `created_at` |
| `ControllerSettings` | Singleton encrypted DNS and alert configuration (`id = 'default'`) | `id`, `cloudflare_api_token_enc`, `cloudflare_zone_id`, `delegated_cname_rules_json`, `caa_preflight_default_enabled`, `webhook_url_enc`, `updated_at` |

## Controller and agent protocol

Agents open outbound TLS WebSocket connections authenticated with mTLS client certificates.

### Bootstrap and renewal endpoints

- `POST /api/agents/enroll` accepts a valid `AgentJoinToken` and an agent CSR. The endpoint atomically marks the token consumed, checks CSR proof of possession, and returns a client certificate signed by the agent CA.
- `POST /api/agents/reenroll` requires an active, unrevoked agent mTLS certificate and accepts a new CSR. The endpoint returns a renewed client certificate bound to the same `Agent` identity.
- Before connecting to `POST /api/agents/enroll`, the agent verifies the controller HTTPS certificate. The agent uses either system CA roots or a pinned controller CA certificate or SPKI SHA-256 fingerprint supplied by the install command. Disabling TLS verification is forbidden.

### WebSocket JSON messages

The WebSocket protocol uses `protocol_version: 1` and carries only CNAME-delegated DNS-01 workflows in MVP. HTTP-01 is excluded from the MVP contract.

| Message type | Direction | Fields | Behavior |
| :--- | :--- | :--- | :--- |
| `DesiredAgentState` (`type: "desired_state"`) | Controller to agent | `protocol_version`, `instances` (list of `instance_id`, optional `csr` `CsrDirective`, optional `deploy` `DeployDirective`) | Sent on WebSocket connect and after any committed state change. Computed by `compute_desired_state(agent_id)`. |
| `CsrSubmitted` (`type: "csr_submitted"`) | Agent to controller | `instance_id`, `generation`, `csr_pem`, `public_key_spki_sha256` | Controller binds the CSR to the authenticated mTLS `Agent`, stores `CertificateRequest`, and wakes `IssuanceLoop`. |
| `DeploymentReported` (`type: "deployment_reported"`) | Agent to controller | `instance_id`, `generation`, `deployment_epoch`, `outcome`, `observed_revision`, `served_fingerprint_sha256`, `cert_not_after`, `logs` | Controller ignores stale epochs, updates observed fields on `ServerCertificateInstance`, and appends `AuditLog`. |

`CsrDirective` carries `generation`, `identifiers`, `key_algorithm` (`ecdsa-p256` or `rsa-2048`), and `rekey`. `DeployDirective` includes `generation`, `deployment_epoch`, `revision`, `fullchain_pem`, `adapter`, `listen_address`, `listen_port`, and `sni_hostname`.

Allowed `DeploymentReported.outcome` values are `verified`, `rolled_back`, `rejected_validation`, and `skipped_stale`. Duplicate snapshots carrying an epoch less than or equal to `last_attempted_epoch` return `skipped_stale` without reloading.

## Target server filesystem layout and deployment sequence

Each target server stores instance directories under `/etc/certguard/certificates/<instance_id>/`. Using `<instance_id>` prevents collisions when two policies or CA environments share one domain name.

```text
/etc/certguard/certificates/<instance_id>/
	state.json
	current -> releases/<revision>
	pending/
		gen-<generation>/
			private.key
	releases/
		<revision>/
			private.key
			fullchain.crt
			metadata.json
```

`state.json` records `instance_id`, `active_revision`, `previous_revision`, `last_attempted_epoch`, and optional `in_progress_epoch`. Every update to `state.json` writes a temporary file, calls `fsync`, runs `os.replace`, and calls `fsync` on the parent directory.

Private keys use mode `0600` when a root master process reads the key. When a non-root process reads the key directly, use mode `0640` owned by the adapter `key_group`.

When `CsrDirective` requests a new generation with `rekey=True`, the agent generates a fresh ECDSA P-256 keypair inside `pending/gen-<generation>/private.key`. That step leaves `current` untouched.

When `DeployDirective` arrives, run these steps in order:

1. Check `deployment_epoch` against `last_attempted_epoch` in `state.json`. If the incoming epoch is not higher, send `DeploymentReported` with `outcome = "skipped_stale"` without changing disk files.
2. Load `pending/gen-<generation>/private.key` for a rekeyed generation, or the active key for a reused generation. Verify that the leaf certificate matches the private key SPKI and covers the requested identifiers.
3. Write `private.key`, `fullchain.crt`, and `metadata.json` into `releases/<revision>/`. Call `fsync` on each file and on the revision directory.
4. Run `ServiceAdapter.validate()` with fixed arguments such as `["nginx", "-t"]` and `shell=False`. If validation fails, delete `releases/<revision>/`, save `last_attempted_epoch`, and send `DeploymentReported` with `outcome = "rejected_validation"` and logs.
5. Save `in_progress_epoch` in `state.json`. Create a temporary symlink to `releases/<revision>/`, atomically run `rename()` over `current`, and call `fsync` on the parent directory.
6. Run `ServiceAdapter.reload()` with fixed arguments such as `["systemctl", "reload", "nginx"]` and `shell=False`.
7. Call `probe_tls` against `listen_address` and `listen_port` with `sni_hostname` using bounded backoff across the worker drain window. Verify the leaf fingerprint, certificate chain validity, identifier coverage, and expiry date.
8. If step 6 or step 7 fails, point `current` back to `previous_revision` and reload the service. Verify the prior fingerprint, save `last_attempted_epoch`, clear `in_progress_epoch`, leave issuance state unchanged, and send `DeploymentReported` with `outcome = "rolled_back"` and logs.
9. On probe success, update `active_revision`, `previous_revision`, and `last_attempted_epoch` in `state.json`. Clear `in_progress_epoch`, remove `pending/gen-<generation>/`, and send `DeploymentReported` with `outcome = "verified"`.

If the agent restarts with `in_progress_epoch` set in `state.json`, the agent probes the target first before completing step 8 or step 9.

## Internal interfaces

- **`SecretBox`.** Encrypts controller secrets with a versioned AEAD envelope formatted as `<key_id>:<base64url(nonce + ciphertext)>`. Loads the master key from outside the database.
- **`AgentCA`.** Exposes `sign_agent_csr(csr_pem, agent_id)` and `verify_session_cert(der_cert)`. Rejects revoked agents on connect and during periodic sweeps.
- **`ACMEProvider`.** Exposes `create_account`, `create_order`, `get_challenges`, `submit_challenge_ready`, `poll_order`, `finalize_order`, `download_certificate`, and `revoke_certificate`. Returns pure dataclasses without leaking library types.
- **`AriClient`.** Calls `get_renewal_info(directory_url, cert_id)` through `httpx` for RFC 9773 polling. Persists `Retry-After` and chooses a random time inside `suggestedWindow` on `IssuedCert`.
- **`ChallengeSolver`.** Exposes `present(record_name, record_value)` returning `DnsRecordRef`, `verify_propagation(record_name, record_value)`, and `cleanup(ref)`. The MVP Cloudflare DNS-01 solver adds and removes single TXT values without overwriting sibling records for the same `_acme-challenge` label.
- **`RateLimitGate`.** Exposes `check_and_reserve(session, identifiers, ca_environment, is_ari_replace)`. Runs synchronously inside `Store.write()` before any ACME HTTP call. Hard blocks at 5 certificates per exact identifier set every 7 days unless `is_ari_replace` is true or an operator supplies an explicit override flag.
- **CAA preflight.** Reads existing CAA records before creating an `Order`. When DNSSEC is active, the dashboard shows RFC 8657 `accounturi` and `validationmethods` guidance.
- **Revocation checks.** Skips OCSP queries.

## Security constraints

- Agents generate domain private keys on target servers and never send those keys to the controller.
- Controller secrets, including ACME account keys, the agent CA key, and DNS API tokens, sit encrypted at rest inside `SecretBox` envelopes.
- The controller stores only hashes of `AgentJoinToken` values, expires each token after a short TTL, and consumes each token atomically once.
- The installer passes `AgentJoinToken` through standard input or a mode `0600` temporary file, never in command-line arguments.
- Agents verify the controller HTTPS certificate on `POST /api/agents/enroll` using system CA roots or a pinned CA certificate or SPKI SHA-256 fingerprint.
- The controller checks agent revocation status on every WebSocket connect and closes active sessions right away upon revocation.
- Agents accept only typed adapter operations using fixed argument arrays with `shell=False`. Agents expose no arbitrary shell execution endpoint and mount no unrestricted Docker socket.
- The controller binds every `CsrSubmitted` message to the mTLS identity of the submitting `Agent`.

## Web dashboard views

The MVP dashboard uses the locked **Restrained Technical Neobrutalism** style with **Quiet routine rows** on **Logs and audit**, served statically from `CERTGUARD_WEB_DIST_DIR`. TypeScript DTOs in `web/src/lib/schema.d.ts` are generated from `web/openapi.json` via `scripts/gen_ts_types.py`.

1. **Overview.** Calls `GET /api/overview` for counts of active certificates, upcoming renewals, failed deployments, offline agents, deployment outcomes, attention queue, and recent activity.
2. **Certificates.** Calls `GET /api/certificates`, `GET /api/certificates/{instance_id}`, `POST /api/policies`, `PATCH /api/policies/{policy_id}`, `POST /api/certificates`, `POST /api/certificates/{instance_id}/retry-deploy`, and `PUT /api/certificates/{instance_id}/rate-limit-override`. Displays separate derived **Issuance** (`awaiting_csr`, `pending_dns`, `renewing`, `rate_limited`, `issued`, `failed`) and applied **Deployment** (`verified`, `rolled_back`, `rejected_validation`, or `pending` when none applied) pills, keeping `skipped_stale` separate as `last_skipped_stale_at`.
3. **Servers and agents.** Calls `GET /api/agents`, `POST /api/agents/join-tokens`, `GET /api/agents/join-tokens/{token_id}`, and `POST /api/agents/{agent_id}/revoke`. The **Add server** modal embeds `spki_pin_sha256` and `--token-stdin` and polls every 2 seconds while open.
4. **DNS and providers.** Calls `GET /api/providers`, `PUT /api/providers`, `POST /api/providers/caa-check`, and `POST /api/providers/webhook/test`. Cloudflare API tokens and webhook URLs are write-only and encrypted at rest with `SecretBox`.
5. **Logs and audit.** Calls `GET /api/audit-logs` with keyset cursor pagination and `GET /api/audit-logs/export` for streaming filtered JSON downloads. Routine rows render compactly with a square dot while exceptions and overrides display full badges.

## Delivery phases and branches

### Phase 1, MVP (6 to 8 weeks)

1. `feat/phase1-scaffold` (merged). Lowered `requires-python` to `>=3.12` in `pyproject.toml`, verified Python 3.12 and 3.13 wheels, and built `certguard.protocol`, `certguard.controller.db`, `SecretBox`, `AgentCA`, the multi-stage Dockerfile, and JSON Schema export tests.
2. `feat/phase1-acme-dns` (merged). Implemented `Rfc8555Client` (`rfc8555.py`) behind `ACMEProvider` on `httpx` and `cryptography`. Added `AriClient`, `RateLimitGate`, CAA preflight, the Cloudflare additive TXT solver, `IssuanceLoop`, and `AriLoop`. Pebble integration tests live in `tests/e2e/test_pebble_e2e.py`.
3. `feat/phase1-agent` (merged). Built `certguard.agent` (`enroll` with TLS pinning, `reenroll`, atomic `state.json`, `pending/gen-<generation>/` isolation, symlink swap, `NginxAdapter`, `probe_tls`, and rollback) and `AgentHub` with `sync.py`. Tested end to end with Pebble for disconnects, stale epochs, aborted rekeys, failed reloads, and restart recovery.
4. `feat/phase1-web` (merged). Built the five dashboard views served from `dist/`, the four-stage `Dockerfile`, and operator documentation. All Phase 1 branches are merged on `main`, ready for `v0.1.0` tagging.

### Phase 2, post-MVP

- Rewrite the agent as one static Go binary generated from the `certguard.protocol` JSON Schema.
- Add ACME account key rollover (`rollover_account_key`).
- Add opt-in shared key distribution groups if operators request multi-server sharing.
- Add deployment adapters for Caddy, Apache, HAProxy, Docker, and Kubernetes.
- Add DNS solvers for AWS Route 53, DigitalOcean, Google Cloud DNS, and `dns-persist-01` after the draft becomes an RFC.
- Add ZeroSSL, Google Public CA, and private ACME CAs.
- Add multi-user RBAC, CLI tooling, and optional multi-controller high availability on PostgreSQL.

## Locked MVP decisions

- **Python version.** Lower `requires-python` in `pyproject.toml` to `>=3.12` on `feat/phase1-scaffold`, targeting Python 3.12 and 3.13 wheels.
- **Multi-server rate-limit policy.** Hard block at 5 certificates per exact identifier set every 7 days with an explicit operator override flag. Shared private keys are excluded from MVP.
- **Renewal key policy.** Set `rekey=True` with a fresh ECDSA P-256 keypair by default on every renewal. Defer ACME account key rollover to Phase 2.
- **HTTP-01 scope.** Exclude HTTP-01 from the MVP WebSocket contract. MVP supports CNAME-delegated DNS-01 only.
