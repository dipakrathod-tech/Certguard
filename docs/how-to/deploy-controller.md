# Deploy the Certguard controller

This guide deploys one Certguard controller container that serves the HTTP and WebSocket API and the compiled React dashboard from `/app/web/dist`.

## Prerequisites

Confirm you have these items before you start:

- Docker Engine with persistent volume support.
- A TLS server certificate and private key for the controller HTTPS listener (`CERTGUARD_TLS_CERT_PATH` and `CERTGUARD_TLS_KEY_PATH`).
- A private directory or volume for `/data`.

The controller fails closed when binding an unauthenticated dashboard to a non-loopback host (including Docker's default internal `0.0.0.0:8443` listener). Set `CERTGUARD_ADMIN_TOKEN` (recommended), or set `CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD=1` only when an authenticated reverse proxy restricts access to dashboard routes.

Generate an admin token of at least 16 non-whitespace characters before starting the container:

```sh
openssl rand -hex 32
```

## Build the image

Run this command from the repository root to build the four-stage image:

```sh
docker build -t certguard:0.1.0 .
```

The `web-builder` stage compiles the React dashboard bundle. The `runtime` stage copies `/app/.venv`, `/app/web/dist`, and `alembic.ini`. The container runs as the non-root `certguard` user with `/data` set to mode `0700`.

## Generate and back up the master key

If you lose this key, you cannot recover encrypted Cloudflare tokens, failure webhook URLs, the agent CA private key, or the ACME account key. Store the key in your secret manager separately from `/data`. Run this command to create a 32-byte base64url master key for `SecretBox`:

```sh
python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"))'
```

## Run migrations

Run Alembic migrations against the persistent volume before you start the controller:

```sh
docker run --rm \
  -v certguard-data:/data \
  --entrypoint alembic \
  certguard:0.1.0 \
  -c /app/alembic.ini upgrade head
```

Confirm that migrations complete through revision `0005_dashboard_settings_and_override`.

## Start the controller

Mount the TLS certificate and key read-only. Pass `CERTGUARD_MASTER_KEY` and `CERTGUARD_PUBLIC_URL` using these environment variables:

| Environment variable | Required | Default | Notes |
| :--- | :--- | :--- | :--- |
| `CERTGUARD_MASTER_KEY` | Yes | None | 32-byte base64url key read by `SecretBox` |
| `CERTGUARD_TLS_CERT_PATH` | Yes | None | Path to the controller TLS certificate inside the container |
| `CERTGUARD_TLS_KEY_PATH` | Yes | None | Path to the controller TLS private key inside the container |
| `CERTGUARD_ADMIN_TOKEN` | On non-loopback | None | Shared operator token (min 16 chars, no whitespace). Exchanges for a `__Host-certguard_session` cookie |
| `CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD` | No | `false` | Boolean opt-out for non-loopback binds behind an authenticated reverse proxy |
| `CERTGUARD_SESSION_TTL_SECONDS` | No | `43200` | Operator session TTL in seconds (`60` to `604800`) |
| `CERTGUARD_ACME_DIRECTORY_URL` | No | None | HTTP or HTTPS ACME directory URL. Enables automatic `Rfc8555Client` and `AriClient` startup |
| `CERTGUARD_ACME_TOS_AGREED` | For new ACME account | `false` | Set to `1` to accept CA terms when registering a new or uncached ACME account |
| `CERTGUARD_ACME_CONTACT_EMAILS` | No | Empty | Comma-separated contact emails for ACME account registration |
| `CERTGUARD_ACME_SSL_CA_PATH` | No | None | Optional CA bundle path for private or test ACME servers such as Pebble |
| `CERTGUARD_ACME_ACCOUNT_KEY_ENVELOPE_PATH` | No | `/data/acme-account.key.enc` | Encrypted ECDSA P-256 ACME account key envelope (mode `0600`) |
| `CERTGUARD_ACME_ACCOUNT_METADATA_PATH` | No | `/data/acme-account.json` | Cached ACME account registration metadata JSON (mode `0644`) |
| `CERTGUARD_PUBLIC_URL` | No | None | External HTTPS URL embedded in enrollment commands |
| `CERTGUARD_CA_DOMAIN` | No | `letsencrypt.org` | CA domain checked during CAA preflight |
| `DATABASE_URL` | No | `sqlite+aiosqlite:////data/app.db` | Async SQLAlchemy database URL |
| `CERTGUARD_WEB_DIST_DIR` | No | None outside Docker, `/app/web/dist` in `Dockerfile` | Directory containing the compiled React dashboard bundle |

Outside Docker, `CERTGUARD_WEB_DIST_DIR` is optional. If you leave `CERTGUARD_WEB_DIST_DIR` unset or point to a directory without `index.html`, FastAPI serves only the HTTP and WebSocket API routes.

Start the controller container with this command:

```sh
docker run -d \
  --name certguard \
  --restart unless-stopped \
  -p 127.0.0.1:8443:8443 \
  -v certguard-data:/data \
  -v /etc/certguard/tls:/tls:ro \
  -e CERTGUARD_MASTER_KEY="<your-base64url-32-byte-key>" \
  -e CERTGUARD_ADMIN_TOKEN="<your-admin-token>" \
  -e CERTGUARD_TLS_CERT_PATH="/tls/server.pem" \
  -e CERTGUARD_TLS_KEY_PATH="/tls/server.key" \
  -e CERTGUARD_PUBLIC_URL="https://certs.example.internal:8443" \
  -e CERTGUARD_CA_DOMAIN="letsencrypt.org" \
  certguard:0.1.0 controller
```

To enable live ACME issuance and ARI polling, also pass `CERTGUARD_ACME_DIRECTORY_URL` and `CERTGUARD_ACME_TOS_AGREED=1` (plus `CERTGUARD_ACME_CONTACT_EMAILS` if desired). Operator sessions live in memory (max 64, cleared on restart). Agent routes (`/api/health`, `/api/agents/enroll`, `/api/agents/reenroll`, and `WS /api/agents/ws`) stay exempt from dashboard session checks.

## Verify the running container

Run these checks to confirm the controller is healthy:

1. Call `GET https://127.0.0.1:8443/api/health` with your CA certificate. Confirm the response is `{"status":"ok"}`.
2. Open `https://127.0.0.1:8443/` in a browser, sign in with `CERTGUARD_ADMIN_TOKEN` when configured, and confirm all five sidebar views load (**Overview**, **Certificates**, **Servers and agents**, **DNS and providers**, and **Logs and audit**).
3. Run `docker exec certguard id`. Confirm the container runs as `certguard`, not `root`.

## Back up the database safely

Do not copy `/data/app.db` with `cp` while the controller runs in SQLite WAL mode. Run `VACUUM INTO` inside the container instead. Back up `agent-ca.crt`, `agent-ca.key.enc`, `acme-account.key.enc`, and `acme-account.json` from `/data` alongside the database snapshot, and store `CERTGUARD_MASTER_KEY` in a separate backup destination.

```sh
docker exec certguard python -c "import sqlite3; c=sqlite3.connect('/data/app.db'); c.execute(\"VACUUM INTO '/data/backup.db'\"); c.close()"
```
