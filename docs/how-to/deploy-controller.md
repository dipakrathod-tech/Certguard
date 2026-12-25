# Deploy the Certguard controller

This guide deploys one Certguard controller container that serves both the HTTP and WebSocket API and the compiled React dashboard from `/app/web/dist`.

## Prerequisites

- Docker Engine with persistent volume support.
- A TLS server certificate and private key for the controller HTTPS listener (`CERTGUARD_TLS_CERT_PATH` and `CERTGUARD_TLS_KEY_PATH`).
- A private directory or volume for `/data`.

Dashboard API endpoints do not include built-in multi-user authentication in `v0.1.0`. Bind the controller port to `127.0.0.1` or place it behind an authenticated reverse proxy. Do not expose dashboard routes directly to the public internet.

## Build the image

Build the four-stage image from the repository root.

```sh
docker build -t certguard:0.1.0 .
```

The `web-builder` stage compiles `web/` into `dist/`. The `runtime` stage copies `/app/.venv`, `/app/web/dist`, and `alembic.ini` and runs as the non-root `certguard` user with `/data` set to mode `0700`.

## Generate and back up the master key

Create a 32-byte base64url master key for `SecretBox`. Store this key in your secret manager separately from `/data/app.db`. Losing the key makes encrypted Cloudflare tokens, webhook URLs, and the agent CA key unrecoverable.

```sh
python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"))'
```

## Run migrations

Run Alembic migrations against the persistent volume before starting the controller.

```sh
docker run --rm \
  -v certguard-data:/data \
  --entrypoint alembic \
  certguard:0.1.0 \
  -c /app/alembic.ini upgrade head
```

You should see migrations complete through revision `0005_dashboard_settings_and_override`.

## Start the controller

Mount the TLS certificate and key read-only and pass `CERTGUARD_MASTER_KEY` and `CERTGUARD_PUBLIC_URL`.

| Environment variable | Required | Default | Notes |
| :--- | :--- | :--- | :--- |
| `CERTGUARD_MASTER_KEY` | Yes | None | 32-byte base64url key read by `SecretBox.from_env()` |
| `CERTGUARD_TLS_CERT_PATH` | Yes | None | Path to the controller TLS certificate inside the container |
| `CERTGUARD_TLS_KEY_PATH` | Yes | None | Path to the controller TLS private key inside the container |
| `CERTGUARD_PUBLIC_URL` | No | None | External HTTPS URL embedded in enrollment commands |
| `CERTGUARD_CA_DOMAIN` | No | `letsencrypt.org` | CA domain checked during CAA preflight |
| `DATABASE_URL` | No | `sqlite+aiosqlite:////data/app.db` | Async SQLAlchemy database URL |
| `CERTGUARD_WEB_DIST_DIR` | No | None in code, `/app/web/dist` in `Dockerfile` | Directory containing the built React `dist/` bundle, read by `ControllerConfig.from_env()` in `src/certguard/controller/config.py` |

Outside Docker, `CERTGUARD_WEB_DIST_DIR` is optional. If you leave it unset or point it at a directory without `index.html`, FastAPI serves only the HTTP and WebSocket API routes.

```sh
docker run -d \
  --name certguard \
  --restart unless-stopped \
  -p 127.0.0.1:8443:8443 \
  -v certguard-data:/data \
  -v /etc/certguard/tls:/tls:ro \
  -e CERTGUARD_MASTER_KEY="<your-base64url-32-byte-key>" \
  -e CERTGUARD_TLS_CERT_PATH="/tls/server.pem" \
  -e CERTGUARD_TLS_KEY_PATH="/tls/server.key" \
  -e CERTGUARD_PUBLIC_URL="https://certs.example.internal:8443" \
  -e CERTGUARD_CA_DOMAIN="letsencrypt.org" \
  certguard:0.1.0 controller
```

## Verify the running container

1. Call `GET https://127.0.0.1:8443/api/health` with your CA certificate and confirm it returns `{"status":"ok"}`.
2. Open `https://127.0.0.1:8443/` in a browser and confirm all five sidebar views load (**Overview**, **Certificates**, **Servers and agents**, **DNS and providers**, and **Logs and audit**).
3. Run `docker exec certguard id` and confirm the container runs as `certguard`, not `root`.

## Back up the database safely

Do not copy `/data/app.db` with `cp` while the controller runs in SQLite WAL mode. Use `VACUUM INTO` inside the container instead, then store the snapshot and `CERTGUARD_MASTER_KEY` in separate backup destinations.

```sh
docker exec certguard python -c "import sqlite3; c=sqlite3.connect('/data/app.db'); c.execute(\"VACUUM INTO '/data/backup.db'\"); c.close()"
```
