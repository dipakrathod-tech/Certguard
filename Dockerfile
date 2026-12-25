ARG UV_VERSION=0.13.10
ARG PNPM_VERSION=12.30.1

FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv

FROM node:24-slim AS web-builder

ARG PNPM_VERSION
RUN npm install -g "pnpm@${PNPM_VERSION}"

WORKDIR /web

COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile

COPY web/index.html web/tsconfig.json web/tsconfig.app.json web/tsconfig.node.json web/vite.config.ts web/components.json ./
COPY web/src ./src
RUN pnpm build

FROM python:3.13-slim AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1 \
    UV_PYTHON=/usr/local/bin/python3 \
    UV_PYTHON_DOWNLOADS=never

COPY --from=uv /uv /bin/uv

WORKDIR /app

COPY pyproject.toml uv.lock README.md LICENSE .python-version ./
RUN uv sync --locked --no-dev --no-install-project

COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13-slim AS runtime

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_URL="sqlite+aiosqlite:////data/app.db" \
    CERTGUARD_WEB_DIST_DIR="/app/web/dist"

RUN groupadd --system certguard \
    && useradd --system --gid certguard --no-create-home --shell /usr/sbin/nologin certguard \
    && mkdir -p /data \
    && chown certguard:certguard /data \
    && chmod 0700 /data

WORKDIR /app

COPY --from=builder /app/.venv /app/.venv
COPY --from=web-builder /web/dist /app/web/dist
COPY alembic.ini /app/alembic.ini

VOLUME ["/data"]

USER certguard

ENTRYPOINT ["certguard"]
