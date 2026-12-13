"""Public policy and history commands replay the same recorded facts."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard import policy_decision_explain as bridge
from codex_plugin_scanner.guard import policy_receipt_explain_legacy as legacy
from codex_plugin_scanner.guard.native_policy_document import policy_query

from .test_policy_local_dx_store import _install_scopes, _receipt


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_receipt_explanation_matches_old_runtime_for_both_cli_commands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "guard-home"
    store = _install_scopes(home)
    receipt_id = "receipt-parity-fixture"
    _receipt(store, receipt_id, harness="codex", artifact_id="pkg:npm/acme-reviewed", decision="warn")

    def run(argv: list[str]) -> dict[str, object]:
        assert main(argv) == 0
        return cast(dict[str, object], json.loads(capsys.readouterr().out))

    policy = ["guard", "policy", "explain", receipt_id, "--home", str(home), "--format", "json"]
    history = ["guard", "history", "--guard-home", str(home), "explain", receipt_id, "--json"]
    status = bridge._native_runtime_status_memo()
    assert status.capabilities is not None and bridge.FEATURE in status.capabilities.features
    with monkeypatch.context() as native_only:

        def no_legacy(*_args: object) -> None:
            pytest.fail("The current runtime must produce both receipt explanations.")

        native_only.setattr(legacy, "explain_receipt_decision", no_legacy)
        native_only.setattr(legacy, "matched_rule_for_receipt", no_legacy)
        current_policy = run(policy)
        current_history = run(history)
    capabilities = replace(
        status.capabilities, features=tuple(x for x in status.capabilities.features if x != bridge.FEATURE)
    )
    monkeypatch.setattr(bridge, "_native_runtime_status_memo", lambda: replace(status, capabilities=capabilities))
    assert current_policy == run(policy)
    assert current_history == run(history)
    decision = cast(dict[str, object], current_policy["decision"])
    matched = cast(dict[str, object], current_history["matched_rule"])
    assert decision["ruleId"] == matched["rule_id"] == "allow-acme-reviewed"
    assert decision["effect"] == matched["effect"] == "allow"
    assert current_policy["note"] == matched["note"] == "publisher_and_workspace_scopes_not_replayed"


@pytest.mark.usefixtures("native_approval_reuse_runtime")
@pytest.mark.parametrize("malformed", [False, True], ids=["refused", "malformed"])
def test_current_receipt_request_failure_never_uses_legacy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, malformed: bool
) -> None:
    home = tmp_path / "guard-home"
    store = _install_scopes(home)
    receipt_id = "receipt-refusal-fixture"
    _receipt(store, receipt_id, harness="codex", artifact_id="pkg:npm/acme-reviewed", decision="warn")

    def refused(query: str, _body: dict[str, object]) -> dict[str, object]:
        assert query == "receipt_explain"
        if malformed:
            return {"decision": {"effect": "allow"}}
        raise bridge.NativePolicyDocumentError("native_policy_document_unbound")

    def no_legacy(*_args: object) -> None:
        pytest.fail("A failed current-runtime request may not be retried with legacy semantics.")

    monkeypatch.setattr(bridge, "policy_query", refused)
    monkeypatch.setattr(legacy, "explain_receipt_decision", no_legacy)
    assert main(["guard", "policy", "explain", receipt_id, "--home", str(home), "--format", "json"]) == 0
    payload = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert payload["note"] == "receipt_not_evaluable"
    assert "decision" not in payload


@pytest.mark.usefixtures("native_approval_reuse_runtime")
@pytest.mark.parametrize("format_name", ["text", "json"])
@pytest.mark.parametrize("field", ["lookup", "candidate-state", "ties", "document"])
def test_incomplete_native_display_decision_is_unavailable(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    format_name: str,
    field: str,
) -> None:
    home = tmp_path / "guard-home"
    store = _install_scopes(home)
    receipt_id = "receipt-display-fixture"
    _receipt(store, receipt_id, harness="codex", artifact_id="pkg:npm/acme-reviewed", decision="warn")
    queries: list[str] = []

    def incomplete(query: str, body: dict[str, object]) -> dict[str, object]:
        assert query == "receipt_explain"
        queries.append(query)
        result = cast(dict[str, object], policy_query(query, body))
        decision = cast(dict[str, object], result["decision"])
        if field == "candidate-state":
            candidates = cast(list[dict[str, object]], decision["candidates"])
            del candidates[0]["state"]
        else:
            del decision["tiedRuleIds" if field == "ties" else field]
        return result

    def no_legacy(*_args: object) -> None:
        pytest.fail("An incomplete native display result may not be retried with legacy semantics.")

    monkeypatch.setattr(bridge, "policy_query", incomplete)
    monkeypatch.setattr(legacy, "explain_receipt_decision", no_legacy)
    assert main(["guard", "policy", "explain", receipt_id, "--home", str(home), "--format", format_name]) == 0
    assert queries == ["receipt_explain"]
    output = capsys.readouterr().out
    if format_name == "json":
        payload = cast(dict[str, object], json.loads(output))
        assert payload["note"] == "receipt_not_evaluable"
        assert payload["decisionId"] == receipt_id
        assert "decision" not in payload
    else:
        assert "receipt_not_evaluable" in output
        assert "Rules considered:" not in output


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_incomplete_native_history_summary_is_unavailable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "guard-home"
    store = _install_scopes(home)
    receipt_id = "receipt-history-display-fixture"
    _receipt(store, receipt_id, harness="codex", artifact_id="pkg:npm/acme-reviewed", decision="warn")
    queries: list[str] = []

    def incomplete(query: str, body: dict[str, object]) -> dict[str, object]:
        assert query == "receipt_explain"
        queries.append(query)
        result = cast(dict[str, object], policy_query(query, body))
        del result["policy_digest"]
        return result

    def no_legacy(*_args: object) -> None:
        pytest.fail("An incomplete native display result may not be retried with legacy semantics.")

    monkeypatch.setattr(bridge, "policy_query", incomplete)
    monkeypatch.setattr(legacy, "matched_rule_for_receipt", no_legacy)
    assert main(["guard", "history", "--guard-home", str(home), "explain", receipt_id, "--json"]) == 0
    assert queries == ["receipt_explain"]
    output = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert output["matched_rule"] == {
        "rule_id": None,
        "effect": "default",
        "description": None,
        "evaluated_against": "current_policy",
        "note": "receipt_not_evaluable",
    }
