"""Raw and resident-projected inputs for live Codex approval revalidation."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import codex_live_decision_revalidation as revalidation_module
from tests.test_codex_live_decision_revalidation import _raw_input_runtime

pytestmark = pytest.mark.usefixtures("approval_questionnaire_mode")


def test_live_store_input_forwards_raw_input_and_caller_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = '{"hook_event_name":"PreToolUse","tool_input":{"command":"git status"}}'
    monkeypatch.setenv("PATH", "/example/bin")
    host = {"tilde_home": None, "default_home": None, "cwd": str(tmp_path)}
    monkeypatch.setattr(revalidation_module, "_host_facts", lambda: host)
    projected = revalidation_module.codex_live_store_input({"hook_input": raw}, home_dir=tmp_path)
    assert projected == {"hook_input": raw, "home_dir": str(tmp_path), "path_env": "/example/bin", "host": host}
    assert revalidation_module.codex_live_store_input({"hook_input": "\ud800"}, home_dir=tmp_path) is None


def test_live_store_input_prefers_matching_native_context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    raw = '{"tool_input": {"command": "git status"}}'
    payload = {"hook_input": raw, "live_input_context": {"path_env": "/public/bin"}}
    host = {"tilde_home": str(tmp_path), "default_home": str(tmp_path), "cwd": str(tmp_path)}
    context = {"home_dir": str(tmp_path), "path_env": "/native/bin", "host": host}

    def no_host_facts() -> None:
        pytest.fail("The worker rebuilt the native host context")

    with monkeypatch.context() as native:
        native.setattr(revalidation_module, "_host_facts", no_host_facts)
        assert revalidation_module.codex_live_store_input(payload, home_dir=tmp_path, native_context=context) == {
            "hook_input": raw,
            **context,
        }

    monkeypatch.setenv("PATH", "/worker/bin")
    worker_home = tmp_path / "worker"
    projected = revalidation_module.codex_live_store_input(payload, home_dir=worker_home, native_context=context)
    assert projected is not None
    assert projected["home_dir"] == str(worker_home)
    assert projected["path_env"] == "/worker/bin"


@pytest.mark.parametrize("prepared_by_store", [False, True])
def test_fresh_review_receives_the_payload_decoded_by_the_resident(
    monkeypatch, tmp_path: Path, prepared_by_store
) -> None:
    hook_input = '{"hook_event_name":"PreToolUse","tool_input":{"command":"git status"}}'
    hook_payload = {"hook_event_name": "PreToolUse", "tool_input": {"command": "git status"}}
    verdict = {"decision": "allow"}
    runtime = _raw_input_runtime()
    reviewed = []
    projection = {
        "hook_payload": revalidation_module.OrderedJson(revalidation_module._WIRE).tag(hook_payload),
        "precheck": {
            "review_required": True,
            "claimed_saved_allow_hash": "fixture-approval-hash",
            "claimed_approval_request_id": "fixture-request",
        },
    }

    def precheck(build, **_kwargs):
        assert not prepared_by_store, "The store already rebuilt the original action"
        query, tagger = build(False)
        assert query["hook_input"] == hook_input
        assert _kwargs["runtime_status"] is runtime
        assert _kwargs["required_feature"] == revalidation_module._INPUT_FEATURE
        assert _kwargs["operation"] == "codex_live_input"
        assert tagger.tag(hook_payload) == projection["hook_payload"]
        return projection

    def reviewer(payload, workspace, claimed_hash, request_id):
        reviewed.append((payload, workspace, claimed_hash, request_id))
        return verdict

    def no_extra_projection(*_args, **_kwargs):
        pytest.fail("The resident decoded an already projected payload twice")

    def unexpected_settlement(*_args, **_kwargs):
        pytest.fail("The fresh review called the legacy verdict operation")

    monkeypatch.setattr(revalidation_module, "native_runtime_status", lambda **_kwargs: runtime)
    monkeypatch.setattr(revalidation_module, "_call", precheck)
    monkeypatch.setattr(revalidation_module, "_project_input", no_extra_projection)
    monkeypatch.setattr(revalidation_module, "native_hook_compose", unexpected_settlement)
    prepared = (
        {
            "precheck": {
                "workspace": str(tmp_path),
                "facts": {"request_id": "fixture-request", "authority_resolved": True},
            },
            "original_input": projection,
        }
        if prepared_by_store
        else None
    )
    reviewed_verdict = revalidation_module.review_codex_live_allow(
        {"workspace": str(tmp_path)},
        {"hook_input": hook_input},
        home_dir=tmp_path,
        reviewer=reviewer,
        request_id="fixture-request",
        authority_resolved=True,
        prepared=prepared,
    )
    assert reviewed_verdict == verdict
    assert reviewed == [(hook_payload, tmp_path, "fixture-approval-hash", "fixture-request")]
