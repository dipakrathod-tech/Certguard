# Contributing to Certguard

Thank you for helping improve Certguard. Do not report security vulnerabilities in public issues or pull requests. Follow [SECURITY.md](SECURITY.md) instead.

All participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Prerequisites

- Python 3.12 or newer (`.python-version` pins `3.13`)
- [`uv`](https://docs.astral.sh/uv/) for Python environments and lockfile checks
- Node.js 24 and `pnpm` 12.30.1 for `web/` (matching [Dockerfile](Dockerfile))
- Docker Engine if you run Pebble end-to-end tests

## Set up a local environment

Clone the repository and install Python and web dependencies from the repository root.

```sh
uv sync
pnpm --dir web install --frozen-lockfile
```

## Run verification checks

Run the Python checks, OpenAPI and TypeScript drift checks, documentation checks, and web checks before you open a pull request.

```sh
.venv/bin/ruff check src tests scripts
.venv/bin/mypy src tests scripts
.venv/bin/pytest -m "not pebble"
.venv/bin/python scripts/export_openapi.py --check
.venv/bin/python scripts/gen_ts_types.py --check
.venv/bin/python scripts/check_docs.py
pnpm --dir web run typecheck
pnpm --dir web run build
```

If you change agent, controller mTLS, ACME, or DNS-01 behavior, run the Pebble end-to-end suite with Docker running.

```sh
CERTGUARD_PEBBLE_E2E=1 .venv/bin/pytest -v -m pebble
```

If you change FastAPI routes or Pydantic response schemas, regenerate `web/openapi.json` and `web/src/lib/schema.d.ts`.

```sh
.venv/bin/python scripts/export_openapi.py
.venv/bin/python scripts/gen_ts_types.py
```

## Respect module boundaries

`certguard.protocol` and `certguard.agent` must not import `sqlalchemy`, `fastapi`, or `aiosqlite`. `tests/test_agent_boundary.py` verifies the agent package boundary in a clean Python subprocess.

## Branch and pull request workflow

1. Do not commit directly to `main`. Create a feature or fix branch from `main`.
2. Keep commits small and verifiable. Signed SSH or GPG commits are encouraged because `main` uses signed commits.
3. Run the verification commands that cover your change.
4. Open a pull request against `main` and fill in the checklist in [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md).

## Contribution licensing

Unless you state otherwise in writing, any contribution you intentionally submit for inclusion in Certguard is licensed under the Apache License, Version 2.0, with no additional terms or conditions. See Section 5 of [LICENSE](LICENSE).
