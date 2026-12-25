from __future__ import annotations

import pytest

import project


def test_resolve_subcommand() -> None:
    assert project.resolve_subcommand(["controller"]) == ("controller", [])
    assert project.resolve_subcommand(
        ["agent", "enroll", "--hostname", "a.example"]
    ) == ("agent", ["enroll", "--hostname", "a.example"])
    with pytest.raises(ValueError, match="missing command"):
        project.resolve_subcommand([])
    with pytest.raises(ValueError, match="unknown command"):
        project.resolve_subcommand(["invalid"])
    with pytest.raises(ValueError, match="unknown command"):
        project.resolve_subcommand(["--help"])


def test_normalize_probe_host() -> None:
    assert project.normalize_probe_host("0.0.0.0") == "127.0.0.1"
    assert project.normalize_probe_host("::") == "::1"
    assert project.normalize_probe_host("[::1]") == "::1"
    assert project.normalize_probe_host("192.0.2.10") == "192.0.2.10"
    assert project.normalize_probe_host("edge.example.com") == "edge.example.com"
    with pytest.raises(ValueError):
        project.normalize_probe_host("")
    with pytest.raises(ValueError):
        project.normalize_probe_host("   ")


def test_is_loopback_bind() -> None:
    for host in ("localhost", "LOCALHOST", "127.0.0.1", "::1", "[::1]"):
        assert project.is_loopback_bind(host) is True
    for host in ("0.0.0.0", "192.0.2.1", "fe80::1%en0", "", "example.com"):
        assert project.is_loopback_bind(host) is False


def test_validate_auth_policy() -> None:
    project.validate_auth_policy("127.0.0.1")
    with pytest.raises(ValueError):
        project.validate_auth_policy("0.0.0.0")
    project.validate_auth_policy("0.0.0.0", admin_token="test-token-123456")
    project.validate_auth_policy("0.0.0.0", allow_unauthenticated=True)
