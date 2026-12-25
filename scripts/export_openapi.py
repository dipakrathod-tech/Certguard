from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from certguard.controller.app import create_app
from certguard.controller.config import ControllerConfig
from certguard.controller.crypto import AgentCA, SecretBox

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "web" / "openapi.json"


def _build_openapi() -> dict[str, object]:
    config = ControllerConfig(database_url="sqlite+aiosqlite:///:memory:")
    agent_ca = AgentCA.generate()
    secret_box = SecretBox({"k1": os.urandom(32)}, "k1")
    app = create_app(config, agent_ca=agent_ca, secret_box=secret_box)
    return app.openapi()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export Certguard controller OpenAPI schema")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    rendered = json.dumps(_build_openapi(), indent=2, sort_keys=True) + "\n"
    if args.check:
        if not args.out.is_file():
            print(f"missing {args.out}", file=sys.stderr)
            return 1
        existing = args.out.read_text(encoding="utf-8")
        if existing != rendered:
            print(f"{args.out} is out of date; run scripts/export_openapi.py", file=sys.stderr)
            return 1
        return 0

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
