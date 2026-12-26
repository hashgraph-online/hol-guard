"""Inert tests for inventory-local MCP capability selection."""

from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard import aibom_mcp_surface_runtime as runtime
from codex_plugin_scanner.guard.native_context import bind_context_digest_home, reset_context_digest_home


@contextmanager
def _bound(home: Path | None):
    token = bind_context_digest_home(home, remember=False)
    try:
        yield
    finally:
        reset_context_digest_home(token)


def test_capability_is_lazy_and_scoped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    home = tmp_path / "home"
    probe = Mock(return_value=True)
    monkeypatch.setattr(runtime, "_probe", probe)

    with runtime.mcp_surface_claims_scope(home):
        with _bound(None):
            assert runtime.mcp_surface_claims_home() is None
        probe.assert_not_called()
        with _bound(home):
            assert runtime.mcp_surface_claims_home() == home
            with runtime.mcp_surface_claims_scope(home):
                assert runtime.mcp_surface_claims_home() == home
        probe.assert_called_once_with(home)

    with _bound(home):
        assert runtime.mcp_surface_claims_home() is None
        with runtime.mcp_surface_claims_scope(home):
            assert runtime.mcp_surface_claims_home() == home
    assert probe.call_count == 2


def test_scope_never_uses_a_different_home_or_retries_negative(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    probe = Mock(side_effect=[False, True])
    monkeypatch.setattr(runtime, "_probe", probe)

    with runtime.mcp_surface_claims_scope(first):
        with _bound(second):
            assert runtime.mcp_surface_claims_home() is None
        probe.assert_not_called()
        with _bound(first):
            assert runtime.mcp_surface_claims_home() is None
            assert runtime.mcp_surface_claims_home() is None
        probe.assert_called_once_with(first)
        with runtime.mcp_surface_claims_scope(second), _bound(second):
            assert runtime.mcp_surface_claims_home() == second
        with _bound(first):
            assert runtime.mcp_surface_claims_home() is None
    assert probe.call_count == 2


def test_probe_compares_real_protocol_roles_without_requerying(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard import native_resident_health as health_module
    from codex_plugin_scanner.guard import native_runtime

    features = (
        "aibom-mcp-surface-trust-claims-v1",
        "resident-health-v1",
        "resident-protocol-v2",
        "runner-authority-v1",
    )
    caps = SimpleNamespace(
        protocol_version=1, build_sha="a" * 40, runtime_version="3.64.0a3", target="x86_64-linux", features=features
    )
    status = SimpleNamespace(available=True, compatible=True, identity=object(), capabilities=caps)
    health = Mock(
        return_value={
            "status": "serving",
            "protocol_version": 2,
            "build_sha": "a" * 40,
            "runtime_version": "3.64.0a3",
            "target": "x86_64-linux",
        }
    )
    launcher = Mock(return_value=status)
    monkeypatch.setattr(native_runtime, "native_runtime_status", launcher)
    monkeypatch.setattr(health_module, "native_resident_health", health)
    with runtime.mcp_surface_claims_scope(tmp_path), _bound(tmp_path):
        assert runtime.mcp_surface_claims_home() == tmp_path
        assert runtime.mcp_surface_claims_home() == tmp_path
    launcher.assert_called_once()
    health.assert_called_once()
    assert health.call_args.kwargs["guard_home"] == tmp_path
    caps.features = tuple(f for f in features if f != "aibom-mcp-surface-trust-claims-v1")
    with runtime.mcp_surface_claims_scope(tmp_path), _bound(tmp_path):
        assert runtime.mcp_surface_claims_home() is None
    health.assert_called_once()
