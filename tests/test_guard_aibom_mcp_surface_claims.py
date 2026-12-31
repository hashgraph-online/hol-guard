"""Inert contract checks for MCP surface scoring ownership in inventory."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard import aibom_trust_metadata as trust
from codex_plugin_scanner.trust_mcp_scoring import build_mcp_surface_domain

_TIMESTAMP = "2026-12-18T12:00:00Z"
_SCHEMA = "guard.aibom-mcp-surface-claims-result.v1"


def _surface(name: str = "Fixture Notes") -> object:
    return SimpleNamespace(
        artifact_type="mcp_server",
        name=name,
        command="fixture-command",
        url="https://example.test/example",
        transport="fixture-other",
    )


def _enrich(home: Path, artifact: object) -> dict[str, object]:
    return trust.apply_local_trust_metadata(
        artifact,
        captured_at=_TIMESTAMP,
        item_kind="mcp_server",
        metadata={"name": "inventory fixture"},
        workspace_dir=home,
    )


def _claims() -> dict[str, object]:
    return {
        "resolution": {"metadata": {"trustDomain": "mcp"}, "trustScore": 50},
        "layers": [],
        "local_security": None,
    }


@pytest.fixture
def home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setattr(trust, "_trust_root_for_artifact", Mock(return_value=tmp_path))
    monkeypatch.setattr(trust, "build_mcp_domain", Mock(return_value=None))
    return tmp_path


def test_native_surface_claims_send_only_admitted_facts(monkeypatch: pytest.MonkeyPatch, home: Path) -> None:
    expected = _claims()
    authority = Mock(return_value={"schema": _SCHEMA, **expected})
    monkeypatch.setattr(trust, "mcp_surface_claims_home", Mock(return_value=home))
    monkeypatch.setattr(trust, "native_runner_authority", authority)
    monkeypatch.setattr(trust, "build_mcp_surface_domain_from_facts", Mock(side_effect=AssertionError("legacy scorer")))
    assert _enrich(home, _surface())["trustResolution"] == expected["resolution"]
    (kind, args), kwargs = authority.call_args
    assert authority.call_count == 1
    assert kind == "aibom_mcp_surface_trust_claims" and kwargs == {"guard_home": home}
    assert set(args) == {"captured_at", "surface", "cisco_layers", "security"}
    assert args["surface"] == {
        "label": "Fixture Notes",
        "has_command": True,
        "has_endpoint": True,
        "secure_endpoint": True,
        "transport": "other",
    }


@pytest.mark.parametrize("result", ["refused", "missing-schema", "wrong-schema", "missing-resolution"])
def test_selected_native_surface_failure_never_calls_legacy(
    monkeypatch: pytest.MonkeyPatch, home: Path, result: str
) -> None:
    response = {"schema": _SCHEMA, **_claims()}
    if result == "refused":
        authority = Mock(side_effect=trust.NativeRunnerAuthorityError("inert refusal"))
    else:
        if result == "missing-schema":
            response.pop("schema")
        if result == "wrong-schema":
            response["schema"] = "unknown"
        if result == "missing-resolution":
            response["resolution"] = None
        authority = Mock(return_value=response)
    monkeypatch.setattr(trust, "mcp_surface_claims_home", Mock(return_value=home))
    monkeypatch.setattr(trust, "native_runner_authority", authority)
    legacy = Mock(side_effect=AssertionError("selected native path may not use Python scoring"))
    monkeypatch.setattr(trust, "build_mcp_surface_domain_from_facts", legacy)
    assert _enrich(home, _surface()) == {"name": "inventory fixture"}
    assert authority.call_count == 1
    legacy.assert_not_called()


@pytest.mark.parametrize(("name", "preflight_calls"), [("é" * 256, 1), ("é" * 257, 0)])
def test_older_runtime_and_out_of_scope_labels_keep_legacy_request(
    monkeypatch: pytest.MonkeyPatch, home: Path, name: str, preflight_calls: int
) -> None:
    capability = Mock(return_value=None)
    authority = Mock(return_value=_claims())
    monkeypatch.setattr(trust, "mcp_surface_claims_home", capability)
    monkeypatch.setattr(trust, "native_runner_authority", authority)
    assert "trustResolution" in _enrich(home, _surface(name))
    (kind, args), kwargs = authority.call_args
    assert capability.call_count == preflight_calls
    assert kind == "aibom_trust_claims" and not kwargs
    assert "domain" in args and "surface" not in args


def test_package_score_precedes_surface_preflight(monkeypatch: pytest.MonkeyPatch, home: Path) -> None:
    package_score = build_mcp_surface_domain(name="package fixture", command=None, url=None, transport=None)
    capability = Mock(side_effect=AssertionError("package-owned score must not probe surface capability"))
    authority = Mock(return_value=_claims())
    monkeypatch.setattr(trust, "build_mcp_domain", Mock(return_value=package_score))
    monkeypatch.setattr(trust, "mcp_surface_claims_home", capability)
    monkeypatch.setattr(trust, "native_runner_authority", authority)
    assert "trustResolution" in _enrich(home, _surface())
    capability.assert_not_called()
    assert authority.call_args.args[0] == "aibom_trust_claims"


def test_missing_trust_root_never_selects_a_surface(monkeypatch: pytest.MonkeyPatch, home: Path) -> None:
    monkeypatch.setattr(trust, "_trust_root_for_artifact", Mock(return_value=None))
    capability = Mock(side_effect=AssertionError("rootless surface must not probe"))
    authority = Mock(side_effect=AssertionError("rootless surface must not claim"))
    monkeypatch.setattr(trust, "mcp_surface_claims_home", capability)
    monkeypatch.setattr(trust, "native_runner_authority", authority)
    assert _enrich(home, _surface()) == {"name": "inventory fixture"}
    capability.assert_not_called()
    authority.assert_not_called()


def test_shared_manifest_servers_keep_single_claim_operation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner import trust_mcp_scoring as scoring

    config = tmp_path / ".mcp.json"
    config.write_text('{"mcpServers":{"a":{"command":"fixture"},"b":{"command":"fixture"}}}', encoding="utf-8")
    monkeypatch.setattr(scoring, "runtime_answer", Mock(return_value=None))
    expected = scoring.build_mcp_domain(tmp_path, ())
    assert expected is not None
    dispatch = Mock(side_effect=AssertionError("separate manifest rubric dispatch"))
    monkeypatch.setattr(scoring, "runtime_answer", dispatch)
    authority = Mock(return_value=_claims())
    monkeypatch.setattr(trust, "native_runner_authority", authority)
    for name in ("a", "b"):
        artifact = SimpleNamespace(
            name=name,
            config_path=str(config),
            artifact_type="mcp_server",
            command="fixture",
            url=None,
            transport="stdio",
        )
        assert _enrich(tmp_path, artifact)["trustResolution"] == _claims()["resolution"]
    dispatch.assert_not_called()
    assert authority.call_count == 2
    for call in authority.call_args_list:
        kind, args = call.args
        assert kind == "aibom_trust_claims"
        assert args["domain"] == trust._domain_request(expected)
