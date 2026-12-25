from __future__ import annotations

import asyncio
import math
import os
import signal
from collections.abc import Sequence

from certguard.agent.adapters.base import AdapterResult

DEFAULT_VALIDATE_CMD: tuple[str, ...] = ("nginx", "-t")
DEFAULT_RELOAD_CMD: tuple[str, ...] = ("systemctl", "reload", "nginx")


def _validate_command(cmd: Sequence[str], label: str) -> tuple[str, ...]:
    if isinstance(cmd, (str, bytes)) or not cmd:
        raise ValueError(f"{label} must be a non-empty sequence of strings")
    result: list[str] = []
    for arg in cmd:
        if not isinstance(arg, str) or not arg:
            raise ValueError(f"{label} arguments must be non-empty strings")
        result.append(arg)
    return tuple(result)


async def _terminate_process_group(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except ProcessLookupError:
            return


class NginxAdapter:
    """Nginx service adapter executing fixed argument arrays without a shell."""

    name = "nginx"

    def __init__(
        self,
        *,
        validate_cmd: Sequence[str] = DEFAULT_VALIDATE_CMD,
        reload_cmd: Sequence[str] = DEFAULT_RELOAD_CMD,
        key_group: str | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self._validate_cmd = _validate_command(validate_cmd, "validate_cmd")
        self._reload_cmd = _validate_command(reload_cmd, "reload_cmd")
        if key_group is not None and (not isinstance(key_group, str) or not key_group.strip()):
            raise ValueError("key_group must be a non-empty string or None")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be a positive finite number")
        self._key_group = key_group
        self._timeout_seconds = float(timeout_seconds)

    @property
    def key_group(self) -> str | None:
        return self._key_group

    async def validate(self) -> AdapterResult:
        return await self._run_fixed(self._validate_cmd)

    async def reload(self) -> AdapterResult:
        return await self._run_fixed(self._reload_cmd)

    async def _run_fixed(self, argv: tuple[str, ...]) -> AdapterResult:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,
            )
        except OSError as exc:
            return AdapterResult(ok=False, exit_code=None, stdout="", stderr=str(exc))

        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(),
                timeout=self._timeout_seconds,
            )
        except asyncio.CancelledError:
            await _terminate_process_group(proc)
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except (TimeoutError, OSError):
                pass
            raise
        except TimeoutError:
            await _terminate_process_group(proc)
            stdout_bytes = b""
            stderr_bytes = b""
            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    proc.communicate(),
                    timeout=2.0,
                )
            except TimeoutError:
                transport = getattr(proc, "_transport", None)
                if transport is not None:
                    transport.close()
            stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()
            timeout_note = f"command timed out after {self._timeout_seconds:g}s"
            combined_err = f"{stderr_text}\n{timeout_note}".strip()
            return AdapterResult(
                ok=False,
                exit_code=None,
                stdout=stdout_bytes.decode("utf-8", errors="replace"),
                stderr=combined_err,
            )

        return AdapterResult(
            ok=proc.returncode == 0,
            exit_code=proc.returncode,
            stdout=stdout_bytes.decode("utf-8", errors="replace"),
            stderr=stderr_bytes.decode("utf-8", errors="replace"),
        )
