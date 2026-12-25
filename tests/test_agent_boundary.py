from __future__ import annotations

import subprocess
import sys


def test_importing_agent_package_does_not_load_controller_dependencies() -> None:
    check = (
        "import sys, certguard.agent, certguard.agent.client, certguard.agent.main, "
        "certguard.agent.state, certguard.agent.tls_probe, certguard.agent.adapters; "
        "forbidden = {'sqlalchemy', 'fastapi', 'aiosqlite'}; "
        "loaded = sorted(m for m in forbidden if m in sys.modules); "
        "assert not loaded, loaded"
    )
    result = subprocess.run(
        [sys.executable, "-c", check],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout
