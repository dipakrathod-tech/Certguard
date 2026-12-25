from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from pathlib import Path

from certguard.agent.adapters.nginx import NginxAdapter
from certguard.agent.client import (
    AgentClientError,
    AgentRunner,
    CaCertFilePin,
    ControllerPinConfig,
    SpkiSha256Pin,
    SystemRootsPin,
    enroll_agent_client,
    read_join_token,
)
from certguard.agent.state import InstanceStore


def _resolve_pin(args: argparse.Namespace) -> ControllerPinConfig:
    if args.ca_cert and args.pin_spki_sha256:
        raise AgentClientError("specify at most one of --ca-cert or --pin-spki-sha256")
    if args.ca_cert:
        return CaCertFilePin(Path(args.ca_cert))
    if args.pin_spki_sha256:
        return SpkiSha256Pin(args.pin_spki_sha256)
    return SystemRootsPin()


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--controller-url", required=True)
    parser.add_argument("--state-dir", default="/var/lib/certguard/agent")
    parser.add_argument("--ca-cert", default=None)
    parser.add_argument("--pin-spki-sha256", default=None)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="certguard agent")
    sub = parser.add_subparsers(dest="agent_command", required=True)

    enroll_cmd = sub.add_parser("enroll", help="Enroll agent using a single-use join token")
    _add_common_args(enroll_cmd)
    enroll_cmd.add_argument("--hostname", required=True)
    enroll_cmd.add_argument("--token-stdin", action="store_true")
    enroll_cmd.add_argument("--token-file", default=None)

    run_cmd = sub.add_parser("run", help="Run the outbound mTLS agent sync loop")
    _add_common_args(run_cmd)
    run_cmd.add_argument("--certs-dir", default="/etc/certguard/certificates")
    run_cmd.add_argument("--key-group", default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        pin = _resolve_pin(args)
        if args.agent_command == "enroll":
            token = read_join_token(
                token_stdin=bool(args.token_stdin),
                token_file=Path(args.token_file) if args.token_file else None,
            )
            identity = asyncio.run(
                enroll_agent_client(
                    args.controller_url,
                    pin=pin,
                    join_token=token,
                    state_dir=Path(args.state_dir),
                    hostname=args.hostname,
                )
            )
            print(identity.agent_id)
            return 0

        if args.agent_command == "run":
            adapter = NginxAdapter(key_group=args.key_group)
            runner = AgentRunner(
                args.controller_url,
                pin=pin,
                state_dir=Path(args.state_dir),
                instance_store=InstanceStore(Path(args.certs_dir)),
                adapters={"nginx": adapter},
            )
            asyncio.run(runner.run())
            return 0
    except (AgentClientError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
