from __future__ import annotations

import importlib.util
import sys
from collections.abc import Sequence
from pathlib import Path

SUPPORTED_COMMANDS: tuple[str, ...] = ("controller", "agent")


def _ensure_src_on_path() -> None:
    if importlib.util.find_spec("certguard") is None:
        src_dir = Path(__file__).resolve().parent / "src"
        if src_dir.is_dir():
            src_str = str(src_dir)
            if src_str not in sys.path:
                sys.path.insert(0, src_str)


_ensure_src_on_path()

from certguard import main as certguard_main  # type: ignore[import-untyped]
from certguard.agent.tls_probe import (  # type: ignore[import-untyped]
    map_probe_connect_host,
)
from certguard.controller.config import (  # type: ignore[import-untyped]
    ControllerConfig,
    is_loopback_host,
    validate_startup_auth_policy,
)


def resolve_subcommand(argv: Sequence[str]) -> tuple[str, list[str]]:
    """Validate and split a CLI argument sequence into command and remaining arguments."""
    if not argv:
        raise ValueError("missing command; expected one of: controller, agent")
    command = argv[0]
    if command not in SUPPORTED_COMMANDS:
        raise ValueError(f"unknown command: {command}")
    return command, list(argv[1:])


def normalize_probe_host(listen_address: str) -> str:
    """Normalize a bind address into a connectable local TLS probe host."""
    return map_probe_connect_host(listen_address)


def is_loopback_bind(host: str) -> bool:
    """Return True if host refers to localhost or a loopback IP address."""
    return is_loopback_host(host)


def validate_auth_policy(
    host: str,
    *,
    admin_token: str | None = None,
    allow_unauthenticated: bool = False,
) -> None:
    """Validate dashboard startup authentication policy for the given bind host."""
    config = ControllerConfig(
        host=host,
        admin_token=admin_token,
        allow_unauthenticated_dashboard=allow_unauthenticated,
    )
    validate_startup_auth_policy(config)


def main(argv: Sequence[str] | None = None) -> None:
    """Run the Certguard CLI from the CS50P root entrypoint."""
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if not raw_args or raw_args[0] in {"-h", "--help"}:
        certguard_main(raw_args)
        return
    try:
        command, rest = resolve_subcommand(raw_args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
    certguard_main([command, *rest])


if __name__ == "__main__":
    main()
