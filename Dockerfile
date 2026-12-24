ARG UV_VERSION=0.13.10

FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv

FROM python:3.13-slim AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1 \
    UV_PYTHON=/usr/local/bin/python3 \
    UV_PYTHON_DOWNLOADS=never

COPY --from=uv /uv /bin/uv

WORKDIR /app

COPY pyproject.toml uv.lock README.md .python-version ./
RUN uv sync --locked --no-dev --no-install-project

COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13-slim AS runtime

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_URL="sqlite+aiosqlite:////data/app.db"

RUN groupadd --system certguard \
    && useradd --system --gid certguard --no-create-home --shell /usr/sbin/nologin certguard \
    && mkdir -p /data \
    && chown certguard:certguard /data \
    && chmod 0700 /data

WORKDIR /app

COPY --from=builder /app/.venv /app/.venv
COPY alembic.ini /app/alembic.ini

VOLUME ["/data"]

USER certguard

ENTRYPOINT ["certguard"]
