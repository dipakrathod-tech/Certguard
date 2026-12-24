# Certguard technical specification

This reference defines the components, data model, protocol messages, target server layout, security rules, dashboard views, roadmap, and open decisions for Certguard. For the reasoning behind each design choice, read [Certguard architecture and design choices](../explanation/architecture.md).

## Repository state and git workflow

The repository contains the initial Python package scaffold, lockfile, and design documentation on `main`. The table reflects the output of `find src docs -maxdepth 3` and `git log --oneline --all` for the initial commit.

| Path or state | Baseline value |
| :--- | :--- |
| `pyproject.toml` | Package name `certguard`, version `0.1.0`, `requires-python = ">=3.15"`, `dependencies = []` |
| `uv.lock` | Lockfile for `certguard` `0.1.0` with `requires-python = ">=3.15"` |
| `src/certguard/__init__.py` | Stub `main()` that prints `"Hello from certguard!"` |
| `README.md` | Empty file |
| `docs/explanation/architecture.md` | Architecture explanation document |
| `docs/reference/specification.md` | Technical specification document |
| `git log --oneline --all` | Single initial commit on `main` |

Keep `main` clean with the initial scaffold and documentation commit. Never commit feature work directly to `main`. Create a new branch from `main` for each implementation phase.

## Runtime stack and storage

The default deployment runs in one Docker container.

| Layer | MVP choice | Post-MVP option |
| :--- | :--- | :--- |
| Controller backend | Python with FastAPI and `asyncio` | Multi-controller deployment with PostgreSQL |
| Frontend | React, TypeScript, Tailwind CSS, and shadcn/ui built with Vite into `dist/` | Same static bundle served by FastAPI |
| Scheduler and relays | `asyncio` tasks inside FastAPI lifespan | Leader-elected or PostgreSQL-backed workers |
| Database | SQLite WAL at `sqlite+aiosqlite:////data/app.db` | PostgreSQL through `DATABASE_URL` (`postgresql+asyncpg://`) |
| ORM and migrations | SQLAlchemy 2.0 async with Alembic | Same |
| ACME client library | Gufo ACME behind internal `ACMEProvider` | Additional CAs (ZeroSSL, Google Public CA, and private ACME CAs) |
| ARI client | Separate `httpx` helper for RFC 9773 | Same behind `ACMEProvider` |
| Agent runtime | Python with `asyncio` | Static Go binary using the same WebSocket protocol |

Estimated idle memory is 60 to 100 MB RAM in one-container SQLite mode and 150 to 220 MB RAM in two-container PostgreSQL mode. Actual usage varies with worker count and load.

### SQLite concurrency and backup requirements

- Open write transactions with `BEGIN IMMEDIATE`.
- Set a SQLite `busy_timeout` so brief writer overlap waits instead of failing with `SQLITE_BUSY`.
- Route background writes through one serialized writer queue in SQLite mode.
- Back up `app.db` with the SQLite online backup API or `VACUUM INTO`. Do not run `cp` on an active WAL database.
- Back up the master encryption key separately from `app.db`. Losing the master key makes encrypted ACME account keys and DNS tokens unrecoverable.

## Data model

Each persistent entity has one responsibility.

| Entity | Role | Key fields |
| :--- | :--- | :--- |
| `CertificatePolicy` | Operator intent for one certificate set | `id`, sorted `identifiers`, `ca_environment`, `challenge_method`, `delegated_cname_target`, `renewal_mode`, `caa_check_enabled` |
| `Agent` | Registered target server identity | `id`, `hostname`, `mtls_fingerprint`, `cert_not_after`, `revoked_at`, `last_heartbeat_at`, `supported_adapters` |
| `AgentJoinToken` | Single-use bootstrap credential | `id`, `token_hash`, `expires_at`, `consumed_at`, `bound_agent_id` |
| `ServerCertificateInstance` | One certificate bound to one `Agent` | `id`, `policy_id`, `agent_id`, `desired_generation`, `observed_generation`, `deployment_epoch`, `issuance_status`, `deployment_status`, `active_revision`, `current_cert_id`, `ari_next_check_at`, `ari_window_start`, `ari_window_end`, `listen_address`, `listen_port`, `sni_hostname` |
| `CertificateRequest` | One CSR submission tied to an agent session | `id`, `instance_id`, `generation`, `csr_pem`, `public_key_spki`, `submitted_by_agent_id`, `created_at` |
| `Order` | One immutable ACME order at the CA | `id`, `request_id`, `order_url`, `status`, `replaces_cert_id`, `expires_at`, `certificate_chain_pem`, `created_at` |
| `Challenge` | One domain validation task inside an `Order` | `id`, `order_id`, `identifier`, `challenge_type`, `token`, `dns_record_name`, `dns_record_value`, `status`, `last_error` |
| `OutboxMessage` | Durable outbound command queue | `id`, `agent_id`, `instance_id`, `deployment_epoch`, `message_type`, `payload_json`, `attempts`, `next_attempt_at`, `acknowledged_at` |
| `RateLimitBucket` | Per-identifier issuance tracker | `id`, `identifiers_hash`, `ca_environment`, `issued_at`, `order_id`, `ari_exempt` |
| `AuditLog` | Immutable history of state transitions and checks | `id`, `actor`, `entity_type`, `entity_id`, `event_type`, `detail_json`, `created_at` |

## Controller and agent protocol

Agents open outbound TLS WebSocket connections authenticated with mTLS client certificates.

### Bootstrap and renewal endpoints

- `POST /api/agents/enroll` accepts a valid `AgentJoinToken` and an agent CSR. The endpoint atomically marks the token consumed, checks CSR proof of possession, and returns a client certificate signed by the agent CA.
- `POST /api/agents/reenroll` requires an active, unrevoked agent mTLS certificate and accepts a new CSR. The endpoint returns a renewed client certificate bound to the same `Agent` identity.

### WebSocket JSON messages

| Message type | Direction | Required fields | Behavior |
| :--- | :--- | :--- | :--- |
| `generate_csr` | Controller to agent | `message_id`, `instance_id`, `generation`, `identifiers`, `key_algorithm`, `rekey` | Agent generates or reuses a local private key, builds a CSR, and returns the CSR in `job_result`. |
| `deploy_cert` | Controller to agent | `message_id`, `instance_id`, `generation`, `deployment_epoch`, `revision`, `fullchain_pem`, `adapter`, `listen_address`, `listen_port`, `sni_hostname` | Agent runs the deployment sequence if `deployment_epoch` exceeds the highest applied epoch on disk. Otherwise, the agent returns the saved state for that `(instance_id, revision)` without reloading. |
| `job_result` | Agent to controller | `message_id`, `instance_id`, `generation`, `deployment_epoch`, `status`, `observed_revision`, `served_fingerprint`, `logs` | Controller ignores stale epochs, updates `observed_generation` after verified success, marks `OutboxMessage` acknowledged, and appends `AuditLog`. |

Duplicate outbox deliveries of the same `(instance_id, revision)` do not trigger a second reload.

## Target server filesystem layout and deployment sequence

Each target server stores certificates under `/etc/certguard/certificates/<domain>/`.

```text
/etc/certguard/certificates/<domain>/
	state.json
	current -> releases/<revision>
	releases/
		<revision>/
			private.key
			fullchain.crt
			metadata.json
```

`state.json` records `instance_id`, `active_revision`, `previous_revision`, and the highest applied `deployment_epoch`. Private keys use mode `0600` when a root master process reads the key. When a non-root process reads the key directly, use mode `0640` owned by the target service group.

When the agent receives `deploy_cert`, run these steps in order:

1. Check `deployment_epoch` against `state.json`. If the incoming epoch is not higher, return the recorded result without changing disk files.
2. Verify that the leaf certificate in `fullchain_pem` matches the local `private.key` and covers the requested identifiers.
3. Write `private.key`, `fullchain.crt`, and `metadata.json` into `releases/<revision>/`. Call `fsync` on each file and on the revision directory.
4. Run the adapter syntax check, such as `nginx -t`. If the check fails, delete `releases/<revision>/` and report `FAILED` with logs in `job_result`.
5. Create a temporary symlink to `releases/<revision>/` and atomically run `rename()` over `current`. Call `fsync` on the parent directory.
6. Run the graceful reload command, such as `systemctl reload nginx`.
7. Open fresh TCP connections to `listen_address` and `listen_port` with `sni_hostname` using bounded backoff across the worker drain window. Verify the leaf fingerprint, certificate chain validity, and expiry date.
8. If step 6 or step 7 fails, flip `current` back to `previous_revision` and reload the service. Verify the prior fingerprint, leave issuance state unchanged, and report `FAILED` with logs in `job_result`.

## ACME and DNS interfaces

- `ACMEProvider` defines `create_account`, `create_order`, `get_challenges`, `finalize_order`, `download_certificate`, `revoke_certificate`, `rollover_account_key`, and `get_renewal_info`.
- `get_renewal_info` calls a separate `httpx` helper for RFC 9773 polling until Gufo ACME supports ARI directly. The helper persists `Retry-After` and chooses a random time inside `suggestedWindow`.
- `ChallengeSolver` defines `present`, `verify_propagation`, and `cleanup`. The MVP Cloudflare DNS-01 solver adds and removes single TXT values without overwriting sibling records for the same `_acme-challenge` label.
- CAA preflight reads existing CAA records before creating an `Order`. When DNSSEC is active, the UI shows RFC 8657 `accounturi` and `validationmethods` guidance.
- Revocation monitoring skips OCSP queries.

## Security constraints

- Agents generate domain private keys on target servers and never send those keys to the controller.
- The controller encrypts ACME account keys, the agent CA key, and DNS API tokens at rest. It loads the master encryption key from outside the database.
- The controller stores only hashes of `AgentJoinToken` values, expires each token after a short TTL, and consumes each token atomically once.
- The installer passes the join token through standard input or a mode `0600` temporary file, never in command-line arguments.
- The controller checks agent revocation status on every WebSocket connect and closes active sessions right away upon revocation.
- Agents accept only typed adapter operations. Agents expose no arbitrary shell execution endpoint and mount no unrestricted Docker socket.
- The controller validates every submitted CSR against the mTLS identity of the submitting `Agent`.

## Web dashboard views

The MVP dashboard contains five views.

1. **Overview.** Displays counts for active certificates, upcoming renewals, failed deployments, and offline agents. It also displays an activity feed.
2. **Certificates.** Lists policies and instances with separate **Issuance** and **Deployment** status pills. Selecting a row opens a detail drawer with six lifecycle steps (`CSR generated`, `DNS-01 verified`, `Certificate issued`, `Configuration check passed`, `Reloaded`, and `TLS verified`). The drawer also shows raw error logs, `RateLimitBucket` warnings, and a **Retry deploy** button that increments `deployment_epoch` without creating an ACME order.
3. **Servers and agents.** Lists connected agents, heartbeat timestamps, agent certificate expiry, and revoke controls. The **Add server** modal creates a single-use `AgentJoinToken` and updates live from waiting to connected.
4. **DNS and providers.** Configures the scoped Cloudflare API token, delegated CNAME alias rules, CAA preflight checks, and one generic webhook URL for failure alerts.
5. **Logs and audit.** Shows a searchable timeline of ACME orders, deployment outputs, fencing rejections, and rollbacks.

## Delivery phases

### Phase 1, MVP (6 to 8 weeks)

1. Week 1. Set up the repository, verify dependency wheels, add a multi-stage Dockerfile for Vite and FastAPI, configure SQLAlchemy 2.0 with Alembic, and create the data model.
2. Weeks 2 and 3. Build `ACMEProvider` on Gufo ACME, Let's Encrypt staging and production modes, the `httpx` ARI helper, `RateLimitBucket` gating, CAA preflight, and the Cloudflare delegated CNAME solver.
3. Weeks 4 and 5. Build the Python `asyncio` agent with `AgentJoinToken` enrollment, mTLS re-enrollment, outbox delivery, and fencing tokens. Add immutable revision swaps, the Nginx adapter, the bounded TLS probe, and compensating rollback.
4. Week 6. Build the five dashboard views listed in this specification.
5. Weeks 7 and 8. Test end to end with Pebble and Let's Encrypt staging. Simulate dropped sockets, stale epochs, failed reloads, and rollback crashes. Write operator documentation and tag `v0.1.0`.

### Phase 2, post-MVP

- Rewrite the agent as one static Go binary using the same WebSocket JSON contract.
- Add deployment adapters for Caddy, Apache, HAProxy, Docker, and Kubernetes.
- Add DNS solvers for AWS Route 53, DigitalOcean, Google Cloud DNS, and `dns-persist-01` after the draft becomes an RFC.
- Add ZeroSSL, Google Public CA, and private ACME CAs.
- Add multi-user RBAC, CLI tooling, and optional multi-controller high availability on PostgreSQL.

## Open decisions before implementation

Resolve these four items before writing database migrations or protocol handlers.

- **Python version.** Verify native wheels for `cryptography`, `aiosqlite`, `asyncpg`, `pydantic`, and `gufo-acme` on Python 3.15, or lower `requires-python` in `pyproject.toml`.
- **Multi-server rate-limit policy.** Choose default behavior when 6 or more target servers request unique keys for one identifier set within 7 days. Options are staggered onboarding, opt-in key sharing inside a defined group, or a hard block with an override flag.
- **Renewal key policy.** Decide whether renewals generate a new private key or reuse the existing key. Also set the schedule for ACME account key rollover.
- **HTTP-01 scope.** Confirm whether `http_challenge` belongs in the MVP WebSocket contract. Wildcard certificates require DNS-01.
