# Certguard architecture and design choices

Certguard is an open-source, self-hosted certificate lifecycle management (CLM) platform for public WebPKI TLS certificates. One Docker container runs the controller. Lightweight agents run on target Linux servers. Private keys stay on each target server, target servers open no inbound ports, and each reload ends with a live TLS handshake check.

This document explains why Certguard uses each architectural pattern. For schemas, protocol messages, file layouts, and locked MVP decisions, read [Certguard technical specification](../reference/specification.md).

## Problems Certguard solves

Teams that run TLS on multiple Linux servers hit four recurring failures. DNS API keys sit on every target server, so one compromised server exposes the production DNS zone. Expired certificates cause outages when renewals stop silently. Broken proxy reloads drop traffic or keep an old certificate active. Controllers mark a certificate complete after issuance even when no target server loads it.

Existing tools leave at least one gap in that chain. The table compares current documented behavior across each project.

| Approach or tool | Location of DNS API keys | Location of server private keys | Delivery method | Live reload check and rollback |
| :--- | :--- | :--- | :--- | :--- |
| [Certbot](https://eff-certbot.readthedocs.io/en/stable/using.html) and [`acme.sh`](https://github.com/acmesh-official/acme.sh) | Each host running the client, unless paired with `acme-dns` | Each target server | Local issuance with `--deploy-hook` or `--install-cert --reloadcmd`. `acme.sh` also ships remote deploy hooks such as `ssh`. | No built-in live TLS handshake probe with automatic previous-revision symlink rollback. Hooks handle `nginx -t` and reload errors. |
| [Certimate](https://github.com/certimate-go/certimate) | Central credential store (70+ DNS providers) | Central server | Central push over SSH and SFTP or cloud and platform APIs | Runs post-deploy commands and workflow checks without a target-side live TLS handshake probe and automatic symlink rollback. |
| [Cert Warden](https://www.certwarden.com/) ([source](https://github.com/gregtwallace/certwarden)) | Central server | Central server, downloaded with a scoped `X-API-Key` | Pull over REST API through Cert Warden Client or companion tools such as `certwarden-deploy` | Runs post-processing actions after pull without a built-in live TLS handshake probe and rollback in the core server. |
| [CertMate](https://github.com/fabriziosalmi/certmate) | Central server | Central server or vault backends by default. Optional CSR-only mode keeps keys on external devices. | Deploy hooks and webhooks. CSR-only mode skips shipping keys. | Includes live TLS **Deployment Probes** and publishing safeguards against partial key and certificate writes, without a target-side agent performing automatic proxy symlink rollback. |
| Certguard | Controller only, scoped to a delegated zone | Target server only, through a CSR flow | Outbound agent WebSocket with mTLS | Atomic symlink swap, live TLS handshake probe, and automatic rollback to `previous_revision`. |

Certguard focuses on public WebPKI certificates issued by a certificate authority (CA) through ACME. The platform also runs two smaller internal systems. An internal agent CA issues mTLS client certificates to agents. A deployment loop converges target servers toward desired certificate state across unreliable networks.

## Why one container and SQLite come first

Multi-container stacks require Redis, Celery, and a separate frontend container. Those extra services slow down setup for small teams and self-hosters. Certguard builds the React dashboard into static files under `dist/` and serves those files from FastAPI. Background loops run inside the FastAPI lifespan through `asyncio`.

SQLite in write-ahead log (WAL) mode is the default database at `sqlite+aiosqlite:////data/app.db`. One file makes backups direct for single-node installs. SQLAlchemy 2.0 in async mode and Alembic migrations let teams switch to PostgreSQL through `DATABASE_URL` when write load grows.

WAL mode lets readers run alongside one writer. Even in WAL mode, SQLite permits only one writer at a time. That limit is documented in [SQLite Write-Ahead Logging](https://sqlite.org/wal.html). Concurrent writes from API requests, agent heartbeats, audit logs, and background loops can raise `SQLITE_BUSY`. Certguard prevents most contention by starting writes with `BEGIN IMMEDIATE`, setting `busy_timeout`, and routing SQLite writes through one `asyncio.Lock`. No loop holds a database transaction open across network calls.

A plain file copy of `app.db` during active WAL writes can corrupt a backup. Use the SQLite online backup API or `VACUUM INTO` instead.

## Why desired-state sync replaces an outbox queue

An imperative job queue reacts to each event once. If a WebSocket drops or the controller restarts mid-command, the controller loses that event until an operator intervenes. Putting those commands in a database outbox table adds a second owner for pending work. Policy edits and retries then require cancellation logic to drop stale queued commands.

Certguard uses pure level-based desired-state sync instead. A level-based loop inspects current state against desired state on every cycle instead of trusting one-time events. The design follows [Kubernetes Controllers](https://kubernetes.io/docs/concepts/architecture/controller/) and the `observedGeneration` convention in [Kubernetes API Conventions](https://github.com/kubernetes/community/blob/main/contributors/devel/sig-architecture/api-conventions.md).

There is no outbox table. Whenever an agent connects or a row changes, the controller computes one `DesiredAgentState` snapshot directly from durable rows. Each `ServerCertificateInstance` owns `desired_generation`, `deployment_epoch`, `observed_generation`, and `last_attempted_epoch`. A policy edit or renewal increments `desired_generation`. A manual retry increments `deployment_epoch`. The agent replies with typed `CsrSubmitted` or `DeploymentReported` messages instead of one mixed callback schema.

Duplicate pushes and delayed callbacks still introduce race conditions. An operator might retry a deployment while an earlier attempt runs. A reconnecting agent might receive an older snapshot after a newer one. Certguard uses `deployment_epoch` as a fencing token. A fencing token lets the agent reject stale writes, as described in Martin Kleppmann's [How to do distributed locking](https://martin.kleppmann.com/2016/02/08/how-to-do-distributed-locking.html). The agent saves `last_attempted_epoch` on disk and skips any lower or equal `DeployDirective`. That persisted epoch also prevents a broken proxy configuration from looping reloads on every reconnect.

## Why issuance splits into four layers and `IssuedCert`

Earlier drafts combined `CertificatePolicy` directly with `ServerCertificateInstance`. That design mixes transient ACME errors into operator intent and complicates retries. Certguard splits issuance into four records that match the hierarchy in cert-manager's [ACME Orders and Challenges](https://cert-manager.io/docs/concepts/acme-orders-challenges/).

1. `CertificatePolicy` defines the domain names, CA environment, key algorithm, and renewal rules that an operator wants.
2. `CertificateRequest` represents one CSR from one agent for a single onboarding or renewal cycle.
3. `Order` tracks one immutable ACME order at the CA. Parameter changes create a new `Order` instead of editing the old row.
4. `Challenge` tracks validation for one identifier inside an `Order`.

Completed certificates also write an `IssuedCert` row that owns ARI polling fields. Storing ARI windows on `IssuedCert` prevents an old renewal window from sticking to a replacement certificate. The instance issuance status is derived from the latest `CertificateRequest`, `Order`, and `Challenge` rows instead of duplicated in a mutable column. An `nginx -t` failure never triggers a new ACME order.

## Why ARI and rate-limit budgets drive renewals

CA/Browser Forum [Ballot SC-081v3](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/) reduces maximum public TLS certificate validity from 398 days to 47 days between March 2026 and March 2029. Shorter lifetimes break fixed renewal timers, especially during mass revocations.

Certguard polls ACME Renewal Information (ARI), defined in [RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html). For each active `IssuedCert`, the controller builds a `CertID` from the base64url Authority Key Identifier and the serial number. Let's Encrypt documents that format in its [guide to integrating ARI](https://letsencrypt.org/2024/04/25/guide-to-integrating-ari-into-existing-acme-clients). The controller queries the CA `renewalInfo` endpoint and persists `Retry-After`. It picks a random time inside `suggestedWindow` and sets `replaces` on the new ACME order.

Let's Encrypt enforces a global limit of 5 certificates per exact set of identifiers every 7 days across all accounts. According to [Let's Encrypt Rate Limits](https://letsencrypt.org/docs/rate-limits/), an eligible ARI renewal with `replaces` is exempt from rate limits once per certificate lifecycle. Non-ARI renewals and initial multi-server rollouts still count against the global cap.

That rule clashes with per-server private keys. If 6 target servers generate unique keys and CSRs for the same identifier set within 7 days, the sixth order hits the cap. Certguard counts issuances per sorted identifier set inside `RateLimitBucket`. In MVP, Certguard hard blocks the sixth non-ARI issuance unless an operator sets an explicit override flag. Certguard does not share private keys across target servers in MVP.

Let's Encrypt turned off its OCSP service on August 6, 2025, and moved revocation to CRLs. See [OCSP Service Has Reached End of Life](https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life). Certguard skips OCSP Must-Staple toggles and OCSP health checks.

Certguard implements `Rfc8555Client` in `src/certguard/controller/acme/rfc8555.py` directly behind `ACMEProvider` using `httpx` and `cryptography`. Pebble integration tests live in `tests/e2e/test_pebble_e2e.py` and run with `CERTGUARD_PEBBLE_E2E=1 .venv/bin/pytest -v -m pebble`.

## Why DNS validation uses CNAME delegation

Standard DNS-01 validation puts production DNS API tokens on target servers. One leaked token lets an attacker alter any record in the production zone.

Certguard isolates DNS write access behind a delegated CNAME record. That design matches [acme-dns](https://github.com/acme-dns/acme-dns). The operator creates one `_acme-challenge.example.com` CNAME pointing to a name in an isolated zone such as `example-com.acme-verify.net`. The controller stores a scoped Cloudflare API token only for that validation zone. Let's Encrypt follows the CNAME during every issuance and renewal.

MVP excludes HTTP-01 from the WebSocket contract because wildcard certificates require DNS-01 and one challenge flow keeps the agent small. Wildcard and apex names in the same order share `_acme-challenge.example.com`. The solver adds and deletes single TXT values by record reference rather than overwriting the full record set. Operators should also consider CAA records with `accounturi` and `validationmethods` from [RFC 8657](https://www.rfc-editor.org/rfc/rfc8657.html). Those parameters bind issuance to one ACME account and validation method when DNSSEC is enabled.

An IETF draft named [draft-ietf-acme-dns-persist](https://datatracker.ietf.org/doc/draft-ietf-acme-dns-persist/) proposes `dns-persist-01`. That challenge replaces per-renewal TXT writes with one persistent DNS record. The draft is at revision `-04` and is not a finalized RFC. Certguard puts DNS validation behind a `ChallengeSolver` interface so a future `dns-persist-01` solver can plug in without changing `Order` code.

## Why keys stay on target servers and how agents prove identity

A CSR signature proves possession of a private key. That signature does not prove which target server created the key. An attacker who copies a CSR could submit it from another machine.

Certguard borrows two controls from [RFC 7030](https://www.rfc-editor.org/rfc/rfc7030.html) and [SPIRE Concepts](https://spiffe.io/docs/latest/spire-about/spire-concepts/).

- **Node attestation with join tokens.** Node attestation proves a target server's identity during initial setup. The **Add server** modal creates a single-use, short-lived `AgentJoinToken` in the style of SPIRE's [`join_token` node attestor](https://github.com/spiffe/spire/blob/main/doc/plugin_server_nodeattestor_jointoken.md). The agent exchanges that token once for an mTLS client certificate from the agent CA. The installer passes the token through standard input or a mode `0600` temporary file to keep it out of process lists and shell history.
- **Controller TLS verification on enroll.** Before sending `AgentJoinToken`, the agent verifies the controller HTTPS certificate. The agent accepts either system CA roots or a pinned controller CA certificate or SPKI SHA-256 fingerprint from the install command.
- **Session-bound proof of possession and renewal.** The controller binds each domain CSR to the authenticated mTLS session identity of the submitting `Agent`. That check blocks cross-server CSR substitution. Before the agent client certificate expires, the agent re-enrolls over its active mTLS connection. That request follows the `/simplereenroll` flow in RFC 7030.

The agent CA introduces a second PKI inside Certguard. Operators must store and back up its key separately from target server keys. The controller checks agent revocation status on every WebSocket connect so operators can drop a compromised target server immediately.

## Why atomic directory swaps and pending keys protect reloads

Generating a new key directly over `current/private.key` during `rekey=True` breaks the live server if the CA order fails. Certguard writes each unissued key into `pending/gen-<generation>/private.key` until the matching `DeployDirective` arrives. Directories use `<instance_id>` instead of `<domain>` so two instances for one domain never collide on disk.

Replacing `fullchain.crt` and `private.key` with two separate `rename()` calls leaves a race window. A proxy that reads files during that gap pairs the new certificate with the old key and fails TLS handshakes.

Certguard uses one atomic symlink swap, modeled on Kubernetes [`AtomicWriter`](https://github.com/kubernetes/kubernetes/blob/master/pkg/volume/util/atomic_writer.go) and the `live` symlink layout in the [Certbot User Guide](https://eff-certbot.readthedocs.io/en/stable/using.html). The agent stages files inside an immutable revision directory. It calls `fsync`, validates the proxy configuration, and runs one atomic `rename()` on the `current` symlink.

Proxy reloads do not finish instantaneously. As [Controlling nginx](https://nginx.org/en/docs/control.html) documents, a `HUP` signal starts new worker processes. Old worker processes close listen sockets, finish active client requests, and exit. A single probe run right after `systemctl reload nginx` may hit a draining worker or a default virtual host. A shared `tls_probe` helper therefore opens fresh TCP sockets to the configured listen address and SNI across a bounded retry window. Each probe checks the leaf fingerprint, chain validity, identifier coverage, and expiry date.

When reload or TLS verification fails, Certguard runs a compensating transaction from the [Saga pattern](https://microservices.io/patterns/data/saga.html). A compensating transaction reverses a completed local step with a second action. The agent points `current` back to `previous_revision`, reloads, and verifies the old fingerprint. Unlike a database rollback, CA issuance and rate-limit consumption cannot reverse. Keeping issuance state intact means a deployment retry never requests another certificate from the CA.

## Why the agent starts in Python and moves to Go

A Python agent built with `asyncio` shares the pure `certguard.protocol` package with the controller. Neither `certguard.protocol` nor `certguard.agent` imports SQLAlchemy, FastAPI, or `aiosqlite`. After the WebSocket contract stabilizes, a single static Go binary removes the Python runtime requirement on target servers. That Go agent targets 5 to 15 MB idle RAM. Exporting JSON Schema from `certguard.protocol` keeps the Go agent locked to the same contract.

## Neighboring systems and where analogies break

Three neighboring fields inform Certguard. Each analogy stops at a clear boundary.

- **Kubernetes operators.** Level-based reconciliation, `observedGeneration`, layered resources, and `AtomicWriter` symlink swaps carry over directly. Kubernetes assumes a shared cluster trust root, stores secrets centrally, and stops at projecting files without a live TLS probe.
- **Zero-trust node identity and device enrollment.** Node attestation, single-use join tokens, proof of possession, and separate enrollment and renewal flows carry over directly. Those systems issue internal private-CA identities instead of public certificates governed by DNS validation and CA rate limits.
- **Transactional releases and sagas.** Idempotent delivery, fencing tokens, immutable revision directories, and compensating rollbacks carry over directly. Proxy reloads drain asynchronously across worker processes, and CA issuance cannot reverse.
