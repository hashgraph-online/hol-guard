"""Host-conditional protection checks use an independent native capability proof."""

import json
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_runtime
from tests import benign_fp_gate_case as gate


def _case():
    return gate.GateCase(
        case_id="fixture@codex",
        base_id="fixture",
        fix_area="negative",
        harness="codex",
        tool="shell",
        tool_input={"command": "fixture"},
        cwd="worktree",
        expect="not_allow",
        sandbox_does_not_protect=True,
        expected_hard_block_reason="native_shell_deferred_text_containment_conflict",
        review_without_workspace_sandbox=True,
    )


def _probe(monkeypatch, tmp_path, available):
    binary = tmp_path / "hol-guard-runtime"
    binary.touch()
    monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", str(binary))
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        lambda: SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=binary, sha256="fixture-digest"),
        ),
    )
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        assert kwargs["check"] is True
        assert kwargs["timeout"] == 15
        return SimpleNamespace(
            stdout=json.dumps(
                {"schema": "guard-contained-entry-cli.v1", "status": "ok", "sandbox_available": available}
            )
        )

    monkeypatch.setattr(gate.subprocess, "run", run)
    return binary, calls


@pytest.mark.parametrize("available", [True, False])
def test_only_independent_selected_runtime_proof_changes_expectation(monkeypatch, tmp_path, available):
    binary, calls = _probe(monkeypatch, tmp_path, available)
    case = _case()
    effective = case.for_host(tmp_path)
    assert effective.expect == ("not_allow" if available else "review")
    assert effective.expected_hard_block_reason == case.expected_hard_block_reason
    assert effective.sandbox_does_not_protect
    assert case.expect == "not_allow"
    assert case.for_host(tmp_path) == effective
    assert calls == [[str(binary), "sandbox", "entry", "status", "--guard-home", str(tmp_path), "--json"]]


def test_malformed_availability_is_not_a_signal_to_lower_the_expectation(monkeypatch, tmp_path):
    _probe(monkeypatch, tmp_path, None)
    with pytest.raises(AssertionError):
        _case().for_host(tmp_path)


def test_unselected_binary_cannot_supply_the_probe(monkeypatch, tmp_path):
    binary, calls = _probe(monkeypatch, tmp_path, False)
    other = binary.with_name("different-runtime")
    other.touch()
    monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", str(other))
    with pytest.raises(AssertionError, match="selected native runtime"):
        _case().for_host(tmp_path)
    assert not calls


def test_native_ci_cannot_hide_a_missing_workspace_sandbox(monkeypatch, tmp_path):
    _probe(monkeypatch, tmp_path, False)
    monkeypatch.setenv("CI", "1")
    monkeypatch.setenv("HOL_GUARD_NATIVE_REGRESSION", "1")
    monkeypatch.setattr(gate.sys, "platform", "linux")
    with pytest.raises(AssertionError, match="native CI workspace sandbox"):
        _case().for_host(tmp_path)
