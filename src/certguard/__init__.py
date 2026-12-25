from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="certguard")
    sub = parser.add_subparsers(dest="command", required=True)
    controller_parser = sub.add_parser(
        "controller",
        help="Run the Certguard controller server",
    )
    sub.add_parser("agent", help="Run Certguard agent commands (enroll, run)")

    raw_args = list(sys.argv[1:] if argv is None else argv)
    if not raw_args or raw_args[0] in {"-h", "--help"}:
        parser.parse_args(raw_args)
        return

    command = raw_args[0]
    rest = raw_args[1:]
    if command == "agent":
        from certguard.agent.main import main as agent_main

        raise SystemExit(agent_main(rest))
    if command == "controller":
        argparse.ArgumentParser(
            prog="certguard controller",
            description=controller_parser.description,
        ).parse_args(rest)
        from certguard.controller.app import build_uvicorn_server, create_app
        from certguard.controller.config import (
            ControllerConfig,
            validate_startup_auth_policy,
        )

        config = ControllerConfig.from_env()
        validate_startup_auth_policy(config)
        app = create_app(config)
        server = build_uvicorn_server(app, config)
        server.run()
        return

    parser.error(f"unknown command: {command}")
