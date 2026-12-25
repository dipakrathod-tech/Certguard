## Why

Briefly state the problem this change solves or the goal it advances.

## What changed

- List the concrete files, modules, or behaviors changed.

## Verification

Check every command you ran and note any skipped checks with a reason.

- [ ] `.venv/bin/ruff check src tests scripts`
- [ ] `.venv/bin/mypy src tests scripts`
- [ ] `.venv/bin/pytest -m "not pebble"`
- [ ] `CERTGUARD_PEBBLE_E2E=1 .venv/bin/pytest -v -m pebble` (when changing agent, controller mTLS, ACME, or DNS-01 code)
- [ ] `.venv/bin/python scripts/export_openapi.py --check`
- [ ] `.venv/bin/python scripts/gen_ts_types.py --check`
- [ ] `.venv/bin/python scripts/check_docs.py`
- [ ] `pnpm --dir web install --frozen-lockfile`
- [ ] `pnpm --dir web run typecheck`
- [ ] `pnpm --dir web run build`

## Known limits and follow-ups

- Note remaining gaps, risks, or follow-up work. Delete this section if empty.
