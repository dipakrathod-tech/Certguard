from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from certguard.agent.adapters import (
    NginxAdapter,
    UnknownAdapterError,
    resolve_adapter,
)


def _write_script(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_resolve_adapter_rejects_unknown_names() -> None:
    adapter = NginxAdapter()
    assert resolve_adapter("nginx", {"nginx": adapter}) is adapter
    with pytest.raises(UnknownAdapterError):
        resolve_adapter("nginx; rm -rf /", {"nginx": adapter})


def test_nginx_adapter_rejects_string_commands() -> None:
    with pytest.raises(ValueError):
        NginxAdapter(validate_cmd="nginx -t")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        NginxAdapter(reload_cmd=())


async def test_nginx_adapter_captures_outputs_and_does_not_use_shell(
    tmp_path: Path,
) -> None:
    sentinel = tmp_path / "pwned"
    validate_script = _write_script(
        tmp_path / "validate.py",
        "import sys; print('syntax ok'); print('warn line', file=sys.stderr)",
    )
    reload_script = _write_script(
        tmp_path / "reload.py",
        "import sys; print('args=' + '|'.join(sys.argv[1:])); sys.exit(0)",
    )
    injected_arg = f"reload; touch {sentinel}"
    adapter = NginxAdapter(
        validate_cmd=(str(validate_script),),
        reload_cmd=(str(reload_script), injected_arg),
        key_group="ssl-cert",
    )

    assert adapter.key_group == "ssl-cert"
    val = await adapter.validate()
    assert val.ok is True
    assert val.exit_code == 0
    assert "syntax ok" in val.stdout
    assert "warn line" in val.stderr

    rel = await adapter.reload()
    assert rel.ok is True
    assert rel.stdout.strip() == f"args={injected_arg}"
    assert not sentinel.exists()


async def test_nginx_adapter_reports_nonzero_missing_binary_and_timeout(
    tmp_path: Path,
) -> None:
    fail_script = _write_script(
        tmp_path / "fail.py",
        "import sys; print('bad config', file=sys.stderr); sys.exit(1)",
    )
    sleep_script = _write_script(
        tmp_path / "sleep.py",
        "import time; time.sleep(5)",
    )
    missing = str(tmp_path / "does-not-exist-nginx")

    failed = await NginxAdapter(validate_cmd=(str(fail_script),)).validate()
    assert failed.ok is False
    assert failed.exit_code == 1
    assert "bad config" in failed.format_logs()

    unavailable = await NginxAdapter(validate_cmd=(missing,)).validate()
    assert unavailable.ok is False
    assert unavailable.exit_code is None
    assert os.path.basename(missing) in unavailable.stderr

    timed_out = await NginxAdapter(
        reload_cmd=(str(sleep_script),),
        timeout_seconds=0.15,
    ).reload()
    assert timed_out.ok is False
    assert timed_out.exit_code is None
    assert "timed out" in timed_out.stderr
