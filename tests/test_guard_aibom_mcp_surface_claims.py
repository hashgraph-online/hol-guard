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
    monkeypatch.setattr(trust, "mcp_manifest_facts", Mock(return_value=None))
    return tmp_path


def test_native_surface_claims_send_only_admitted_facts(monkeypatch: pytest.MonkeyPatch, home: Path) -> None:
    expected = _claims()
    authority = Mock(return_value={"schema": _SCHEMA, **expected})
    monkeypatch.setattr(trust, "mcp_surface_claims_home", Mock(return_value=home))
    monkeypatch.setattr(trust, "native_runner_authority", authority)
    monkeypatch.setattr(
        trust,
        "build_mcp_surface_domain_from_facts",
        Mock(side_effect=AssertionError("legacy scorer")),
    )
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
    monkeypatch.setattr(
        trust,
        "mcp_manifest_facts",
        Mock(return_value=trust.McpManifestFacts(True, False, False, True)),
    )
    monkeypatch.setattr(trust, "mcp_manifest_claims_home", Mock(return_value=None))
    monkeypatch.setattr(trust, "build_mcp_manifest_domain_from_facts", Mock(return_value=package_score))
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
    config.write_text(
        '{"mcpServers":{"a":{"command":"fixture"},"b":{"command":"fixture"}}}',
        encoding="utf-8",
    )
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


@pytest.mark.parametrize("raw", ['{"mcpServers":{"alpha":{"command":"synthetic-tool"}}}', "invalid", "{}"])
def test_native_manifest_claims_send_only_four_facts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    config = tmp_path / ".mcp.json"
    config.write_text(raw, encoding="utf-8")
    artifact = SimpleNamespace(
        artifact_type="mcp_server",
        name="fixture",
        config_path=str(config),
        command="synthetic-tool",
        url="https://example.test/fixture",
        transport="stdio",
    )
    monkeypatch.setattr(trust, "mcp_manifest_claims_home", Mock(return_value=tmp_path))
    monkeypatch.setattr(
        trust,
        "mcp_surface_claims_home",
        Mock(side_effect=AssertionError("surface probe")),
    )
    legacy = Mock(side_effect=AssertionError("legacy manifest scoring"))
    monkeypatch.setattr(trust, "build_mcp_manifest_domain_from_facts", legacy)
    response = {"schema": "guard.aibom-mcp-manifest-claims-result.v1", **_claims()}
    authority = Mock(return_value=response)
    monkeypatch.setattr(trust, "native_runner_authority", authority)
    assert _enrich(tmp_path, artifact)["trustResolution"] == response["resolution"]
    (kind, args), kwargs = authority.call_args
    assert kind == "aibom_mcp_manifest_trust_claims" and kwargs == {
        "guard_home": tmp_path,
        "extra_features": ("aibom-mcp-manifest-trust-claims-v1",),
    }
    assert set(args) == {"captured_at", "manifest", "cisco_layers", "security"}
    assert args["manifest"] == {
        "parse_valid": raw != "invalid",
        "named": "mcpServers" in raw,
        "endpoint": "mcpServers" in raw,
        "shape": raw != "invalid",
    }
    legacy.assert_not_called()
    authority.assert_called_once()


@pytest.mark.parametrize("invalid", ["refused", "wrong-schema", "no-domain"])
def test_selected_manifest_never_replays_legacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, invalid: str) -> None:
    config = tmp_path / ".mcp.json"
    config.write_text("{}", encoding="utf-8")
    artifact = SimpleNamespace(artifact_type="mcp_server", config_path=str(config))
    monkeypatch.setattr(trust, "mcp_manifest_claims_home", Mock(return_value=tmp_path))
    legacy = Mock(side_effect=AssertionError("legacy manifest scoring"))
    monkeypatch.setattr(trust, "build_mcp_manifest_domain_from_facts", legacy)
    response = {"schema": "guard.aibom-mcp-manifest-claims-result.v1", **_claims()}
    if invalid == "wrong-schema":
        response["schema"] = _SCHEMA
    elif invalid == "no-domain":
        response["resolution"] = None
    authority = Mock(return_value=response)
    if invalid == "refused":
        authority.side_effect = trust.NativeRunnerAuthorityError("inert refusal")
    monkeypatch.setattr(trust, "native_runner_authority", authority)
    assert _enrich(tmp_path, artifact) == {"name": "inventory fixture"}
    legacy.assert_not_called()
    authority.assert_called_once()


def test_uncertain_manifest_selection_cannot_synthesize_legacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    config = tmp_path / ".mcp.json"
    config.write_text('{"mcpServers":{"synthetic":{"command":"fixture"}}}', encoding="utf-8")
    artifact = SimpleNamespace(
        name="synthetic",
        config_path=str(config),
        artifact_type="mcp_server",
        command="fixture",
        url=None,
        transport="stdio",
    )
    monkeypatch.setattr(
        trust,
        "mcp_manifest_claims_home",
        Mock(side_effect=trust.NativeRunnerAuthorityError("synthetic-private-selection-detail")),
    )
    legacy = Mock(side_effect=AssertionError("uncertain manifest must not run legacy"))
    monkeypatch.setattr(trust, "build_mcp_manifest_domain_from_facts", legacy)
    authority = Mock(side_effect=AssertionError("no independent evidence to compose"))
    monkeypatch.setattr(trust, "native_runner_authority", authority)
    assert "trustResolution" not in _enrich(tmp_path, artifact)
    legacy.assert_not_called()
    authority.assert_not_called()

    assert [record.getMessage() for record in caplog.records if record.name == trust.__name__] == [
        "aibom_mcp_manifest_selection_unavailable"
    ]
    assert "synthetic-private-selection-detail" not in caplog.text
    assert "aibom_mcp_manifest_baseline_unavailable" not in caplog.text


@pytest.mark.parametrize("case", ["prior", "current", "cold", "probe_missed", "bad_health", "hostless"])
def test_manifest_capability_distinguishes_compatibility_from_uncertainty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    from codex_plugin_scanner.guard import aibom_mcp_surface_runtime as runtime
    from codex_plugin_scanner.guard import native_resident_health as health_module
    from codex_plugin_scanner.guard import native_runner_authority as authority_module
    from codex_plugin_scanner.guard import native_runtime, native_runtime_absence

    features = {"resident-health-v1", "resident-protocol-v2", "runner-authority-v1"}
    if case != "prior":
        features.add("aibom-mcp-manifest-trust-claims-v1")
    caps = SimpleNamespace(
        protocol_version=1,
        features=features,
        build_sha="a" * 40,
        runtime_version="3.63.0",
        target="x86_64-linux",
    )
    available = case not in ("probe_missed", "hostless")
    status = SimpleNamespace(
        available=available,
        compatible=available,
        identity=object() if available else None,
        capabilities=caps if available else None,
        mode="auto",
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", Mock(return_value=status))
    monkeypatch.setattr(
        native_runtime_absence,
        "native_runtime_hostless",
        Mock(return_value=case == "hostless"),
    )
    ready = {
        "status": "serving",
        "protocol_version": 2,
        "build_sha": caps.build_sha,
        "runtime_version": caps.runtime_version,
        "target": caps.target,
    }
    if case == "cold":
        health = Mock(side_effect=[None, ready])
    elif case == "current":
        health = Mock(return_value=ready)
    else:
        health = Mock(return_value=None)
    bootstrap = Mock(return_value={"resolution": None, "layers": [], "local_security": None})
    monkeypatch.setattr(authority_module, "native_runner_authority", bootstrap)
    monkeypatch.setattr(health_module, "native_resident_health", health)
    if case in ("probe_missed", "bad_health"):
        with pytest.raises(trust.NativeRunnerAuthorityError):
            runtime._probe_manifest(tmp_path)
    else:
        assert runtime._probe_manifest(tmp_path) is (case in ("current", "cold"))
    if case in ("cold", "bad_health"):
        bootstrap.assert_called_once_with(
            "aibom_trust_claims",
            {
                "captured_at": "2000-01-01T00:00:00Z",
                "domain": None,
                "cisco_layers": [],
                "security": None,
            },
            guard_home=tmp_path,
        )
    else:
        bootstrap.assert_not_called()
    expected_health_calls = {"current": 1, "cold": 2, "bad_health": 2}
    assert health.call_count == expected_health_calls.get(case, 0)


@pytest.mark.parametrize("failure", ["refusal", "malformed"])
def test_manifest_failure_preserves_independent_evidence_without_baseline(tmp_path, monkeypatch, failure, caplog):
    config = tmp_path / ".mcp.json"
    config.write_text("{}", encoding="utf-8")
    artifact = SimpleNamespace(artifact_type="mcp_server", config_path=str(config))
    monkeypatch.setattr(trust, "mcp_manifest_claims_home", Mock(return_value=tmp_path))
    legacy = Mock(side_effect=AssertionError("legacy manifest scoring"))
    monkeypatch.setattr(trust, "build_mcp_manifest_domain_from_facts", legacy)
    layers = [{"synthetic": "independent layer"}]
    security = {"synthetic": "independent security"}
    monkeypatch.setattr(trust, "_cisco_layer_requests", Mock(return_value=layers))
    monkeypatch.setattr(trust, "_local_mcp_security_request", Mock(return_value=security))
    result = {"resolution": None, "layers": layers, "local_security": security}
    refused = trust.NativeRunnerAuthorityError("synthetic") if failure == "refusal" else {}
    authority = Mock(side_effect=[refused, result])
    monkeypatch.setattr(trust, "native_runner_authority", authority)
    report = _enrich(tmp_path, artifact)
    assert "trustResolution" not in report
    assert report["trustLayers"] == layers and report["localSecurity"] == security
    assert "aibom_mcp_manifest_baseline_unavailable" in caplog.text
    assert [call.args[0] for call in authority.call_args_list] == [
        "aibom_mcp_manifest_trust_claims",
        "aibom_trust_claims",
    ]
    assert authority.call_args.args[1] == {
        "captured_at": _TIMESTAMP,
        "domain": None,
        "cisco_layers": layers,
        "security": security,
    }
    legacy.assert_not_called()


@pytest.mark.parametrize("matches", [False, True])
@pytest.mark.parametrize("feature_present", [False, True])
def test_force_manifest_selection_is_bound_to_explicit_developer_binary(
    tmp_path, monkeypatch, matches, feature_present
):
    from codex_plugin_scanner.guard import aibom_mcp_surface_runtime as runtime
    from codex_plugin_scanner.guard import native_runtime

    selected = tmp_path / "explicit-runtime"
    monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", str(selected))
    features = {"resident-health-v1", "resident-protocol-v2", "runner-authority-v1"}
    if feature_present:
        features.add("aibom-mcp-manifest-trust-claims-v1")
    status = SimpleNamespace(
        mode="force",
        available=True,
        compatible=True,
        manifest=None,
        identity=SimpleNamespace(path=selected if matches else tmp_path / "other-runtime"),
        capabilities=SimpleNamespace(
            protocol_version=1,
            features=features,
            build_sha="unknown",
            runtime_version="3.63.0",
            target="x86_64-linux",
        ),
    )
    from codex_plugin_scanner.guard import native_resident_health as health_module

    health = Mock(
        return_value={
            "status": "serving",
            "protocol_version": 2,
            "build_sha": "unknown",
            "runtime_version": "3.63.0",
            "target": "x86_64-linux",
        }
    )
    monkeypatch.setattr(health_module, "native_resident_health", health)
    monkeypatch.setattr(native_runtime, "native_runtime_status", Mock(return_value=status))
    if matches:
        assert runtime._probe_manifest(tmp_path) is feature_present
    else:
        with pytest.raises(trust.NativeRunnerAuthorityError):
            runtime._probe_manifest(tmp_path)
    assert health.call_count == int(matches and feature_present)
    if matches and feature_present:
        health.return_value = {"status": "serving", "protocol_version": 2, "build_sha": "wrong"}
        with pytest.raises(trust.NativeRunnerAuthorityError):
            runtime._probe_manifest(tmp_path)


def test_manifest_probe_failure_does_not_disable_subsequent_artifacts(tmp_path, monkeypatch):
    from codex_plugin_scanner.guard import aibom_mcp_surface_runtime as runtime
    from codex_plugin_scanner.guard.native_context import bound_context_digest_home

    probe = Mock(side_effect=[trust.NativeRunnerAuthorityError("temporary"), True])
    monkeypatch.setattr(runtime, "_probe_manifest", probe)
    now = [100.0]
    monkeypatch.setattr(runtime.time, "monotonic", lambda: now[0])
    with bound_context_digest_home(tmp_path), runtime.mcp_surface_claims_scope(tmp_path):
        for _ in range(10):
            with pytest.raises(trust.NativeRunnerAuthorityError):
                runtime.mcp_manifest_claims_home()
        assert probe.call_count == 1
        now[0] += runtime._MANIFEST_PROBE_BACKOFF_SECONDS
        assert runtime.mcp_manifest_claims_home() == tmp_path
        assert runtime.mcp_manifest_claims_home() == tmp_path
    assert probe.call_count == 2


def test_manifest_probe_failures_have_scope_budget(tmp_path, monkeypatch):
    from codex_plugin_scanner.guard import aibom_mcp_surface_runtime as runtime
    from codex_plugin_scanner.guard.native_context import bound_context_digest_home

    probe = Mock(side_effect=trust.NativeRunnerAuthorityError("temporary"))
    monkeypatch.setattr(runtime, "_probe_manifest", probe)
    now = [100.0]
    monkeypatch.setattr(runtime.time, "monotonic", lambda: now[0])
    with bound_context_digest_home(tmp_path), runtime.mcp_surface_claims_scope(tmp_path):
        for _ in range(12):
            with pytest.raises(trust.NativeRunnerAuthorityError):
                runtime.mcp_manifest_claims_home()
            now[0] += runtime._MANIFEST_PROBE_BACKOFF_SECONDS
    assert probe.call_count == runtime._MAX_MANIFEST_PROBE_FAILURES
