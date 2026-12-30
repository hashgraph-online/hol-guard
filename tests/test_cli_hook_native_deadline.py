"""A one-shot CLI hook must hand the native review a real bounded deadline."""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_payload_facts
from codex_plugin_scanner.guard.cli import commands_hook, commands_hook_native_authority
from codex_plugin_scanner.guard.config import GuardConfig
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.mdm.runtime_request import RequestWithFeatures
from codex_plugin_scanner.guard.native_payload_facts import (
    CliAdmission,
    collect_hook_execution_environment,
    current_hook_execution_environment,
    native_cli_hook_admission,
    native_cli_hook_input,
)
from codex_plugin_scanner.guard.store import GuardStore

_PAYLOAD = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git status"}}


def test_hinted_deadline_bounds_blocked_policy_readiness(tmp_path):
    class BlockedPublisher:
        last_error = None

        def start(self) -> None:
            return None

        def workspace_policy_pending(self, _workspace) -> bool:
            return True

        def wait_until_ready(self, deadline: float, **_kwargs: object) -> bool:
            time.sleep(max(0.0, deadline - time.monotonic()))
            return False

    worker = HookWorker(
        store=GuardStore(tmp_path / "guard-home"),
        wait_for_native_policy=False,
        publish_native_policy=False,
    )
    worker._publish_native_policy = True
    worker.policy_snapshot_publisher = BlockedPublisher()  # type: ignore[assignment]
    started = time.monotonic()
    try:
        event, deadline, *_ = native_cli_hook_admission({**_PAYLOAD, "guard_remaining_ms": 1500}, started_at=started)
        assert event == "PreToolUse"
        snapshot = worker._native_policy_snapshot(tmp_path / "workspace", deadline=deadline)
    finally:
        worker.close()
    assert time.monotonic() - started < 1.5
    assert snapshot is None


def test_non_finite_seconds_leave_the_ms_hint_available():
    started = time.monotonic()
    event, deadline, *_ = native_cli_hook_admission(
        {**_PAYLOAD, "guard_remaining_seconds": float("nan"), "guard_remaining_ms": 2000},
        started_at=started,
    )
    assert event == "PreToolUse"
    assert deadline - started == pytest.approx(1.75)


def test_cli_hook_without_a_hint_reviews_under_the_explicit_maximum():
    before = time.monotonic()
    event, deadline, *_ = native_cli_hook_admission(_PAYLOAD, started_at=before)
    # The edge's own default is 0.75 s; a one-shot CLI hook gets the full budget.
    assert event == "PreToolUse"
    assert deadline - before == pytest.approx(9.75)


@pytest.mark.parametrize(
    ("hints", "expected_seconds"),
    [
        ({"guard_remaining_ms": 300}, 0.3),
        ({"guard_remaining_seconds": 0.50, "guard_remaining_ms": 300}, 0.5),
        ({"guard_remaining_seconds": -1, "guard_remaining_ms": 300}, 0.3),
        ({"guard_remaining_seconds": 9}, 9.0),
        ({"guard_remaining_seconds": 600}, 10.0),
        ({}, 10.0),
    ],
)
def test_cold_cli_lookup_deadline_stays_within_the_harness_budget(monkeypatch, hints, expected_seconds):
    started = 100.0
    deadlines = []

    def unavailable(*_args, deadline, **_kwargs):
        deadlines.append(deadline)
        return None

    monkeypatch.setattr(native_payload_facts, "runtime_answer", unavailable)
    result = native_cli_hook_admission({**_PAYLOAD, **hints}, started_at=started)
    assert deadlines == [pytest.approx(started + expected_seconds)]
    assert result == CliAdmission(None, started, None)


def test_environment_commitment_matches_handoff_and_keeps_private_values_local(monkeypatch):
    monkeypatch.delenv("HOL_GUARD_HOOK_HANDED_OFF", raising=False)
    monkeypatch.setenv("GIT_CONFIG_VALUE_7", "private")
    monkeypatch.setenv("GIT_CONFIG_KEY_8", "outside")
    monkeypatch.setenv("GIT_CONFIG_VALUE_8", "outside")
    monkeypatch.setenv("PAGER", "")
    monkeypatch.setenv("HOME", "")
    monkeypatch.setenv("XDG_CONFIG_HOME", "")
    inputs, identity = native_payload_facts.cli_hook_environment_inputs()
    assert inputs["GIT_CONFIG_VALUE_7"] == ""
    assert "GIT_CONFIG_KEY_8" not in inputs and "GIT_CONFIG_VALUE_8" not in inputs
    assert "PAGER" in identity["environment_names"]
    monkeypatch.setenv("HOL_GUARD_HOOK_HANDED_OFF", "1")
    assert native_payload_facts.cli_hook_environment_inputs() == (inputs, identity)
    fallback = native_payload_facts.unverified_environment()
    assert fallback["environment_digest"] == identity["environment_digest"]
    assert fallback["home"] == "" and fallback["xdg_config_home"] is None
    monkeypatch.setenv("GIT_CONFIG_VALUE_7", "changed")
    updated, binding = native_payload_facts.cli_hook_environment_inputs()
    assert updated == inputs and binding["environment_digest"] != identity["environment_digest"]


@pytest.mark.parametrize("local_projection", [False, True])
def test_cli_projects_lookup_fields_without_forwarding_the_full_environment(monkeypatch, local_projection):
    for name in native_payload_facts.LIBRARY_SEARCH_PATH_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOOK_FIXTURE_PRIVATE", "fixture-value")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.quotePath")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "fixture-configuration")
    monkeypatch.setenv("NODE_OPTIONS", "--max-old-space-size=256")
    expected = collect_hook_execution_environment()
    identity_names = {"environment_digest", "environment_names"}

    def answer(feature, command, request, **kwargs):
        assert (feature, command) == ("native-hook-cli-admission-v1", "hook-cli-admission")
        assert isinstance(request, RequestWithFeatures)
        assert kwargs["output_limit"] > 512 * 1024
        assert kwargs["deadline"] == (100.1 if local_projection else 110.0)
        assert "environment_keys" not in kwargs
        legacy = request.build(())
        assert legacy == ({} if local_projection else {"hook_event_name": "PreToolUse"})
        current = request.build(("native-hook-cli-environment-v1",))
        assert isinstance(current, str)
        inputs = json.loads(current)["execution_environment_inputs"]
        assert isinstance(inputs, dict)
        assert "HOOK_FIXTURE_PRIVATE" not in inputs
        assert inputs["GIT_CONFIG_VALUE_0"] == ""
        assert inputs["NODE_OPTIONS"] == "--max-old-space-size=256"
        return {
            "event_name": "PreToolUse",
            "budget_seconds": 2.0,
            "execution_environment": {key: value for key, value in expected.items() if key not in identity_names},
        }

    monkeypatch.setattr(native_payload_facts, "runtime_answer", answer)
    if local_projection:
        monkeypatch.setattr(native_payload_facts.time, "monotonic", lambda: 100.0)
        assert current_hook_execution_environment(deadline=100.1) == expected
        return
    assert native_cli_hook_admission(_PAYLOAD, started_at=100.0, capture_environment=True) == CliAdmission(
        "PreToolUse", 102.0, expected
    )


@pytest.mark.skipif(os.name == "nt", reason="POSIX environment surrogateescape behavior")
def test_local_projection_keeps_the_legacy_stamp_for_non_utf_lookup_inputs(monkeypatch):
    monkeypatch.setenv("LD_LIBRARY_PATH", "fixture-\udcff")
    expected = collect_hook_execution_environment()

    def answer(_feature, _command, request, **kwargs):
        assert kwargs["deadline"] == 100.25
        assert isinstance(request, RequestWithFeatures)
        assert request.build(("native-hook-cli-environment-v1",)) == {}
        return {"event_name": "PreToolUse", "budget_seconds": 2.0}

    monkeypatch.setattr(native_payload_facts.time, "monotonic", lambda: 100.0)
    monkeypatch.setattr(native_payload_facts, "runtime_answer", answer)
    assert current_hook_execution_environment(deadline=101.0) == expected
    assert expected["library_search_paths"].get("LD_LIBRARY_PATH") is None


def test_cli_keeps_legacy_admission_when_combined_environment_request_is_too_large(monkeypatch):
    payload = {"hook_event_name": "PreToolUse", "eventName": ""}
    payload["eventName"] = "x" * (64 * 1024 - len(json.dumps(payload)))
    inputs = {"NODE_OPTIONS": ""}
    inputs["NODE_OPTIONS"] = "x" * (448 * 1024 - len(json.dumps(inputs)))
    monkeypatch.setattr(native_payload_facts, "cli_hook_environment_inputs", lambda: (inputs, {"test": "identity"}))

    def answer(_feature, _command, request, **_kwargs):
        assert isinstance(request, RequestWithFeatures)
        assert request.build(("native-hook-cli-environment-v1",)) == payload
        return {"event_name": "PreToolUse", "budget_seconds": 2.0, "execution_environment": {}}

    monkeypatch.setattr(native_payload_facts, "runtime_answer", answer)
    result = native_cli_hook_admission(payload, started_at=100.0, capture_environment=True)
    assert result == CliAdmission("PreToolUse", 102.0, None)


def test_cli_input_returns_payload_and_admission_together(monkeypatch):
    monkeypatch.setenv("HOOK_FIXTURE_PRIVATE", "fixture-value")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.quotePath")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "fixture-configuration")
    raw = '{"hook_event_name":"PreToolUse","guard_remaining_ms":1000}'
    start = 100.0

    def answer(feature, command, request, **kwargs):
        assert (feature, command) == ("native-hook-cli-input-v1", "hook-cli-input")
        assert kwargs["deadline"] == start + 1.0
        encoded = request()
        assert isinstance(encoded, str)
        packet = json.loads(encoded)
        assert packet["payload_json"] == raw
        inputs = packet["execution_environment_inputs"]
        assert "HOOK_FIXTURE_PRIVATE" not in inputs
        assert inputs["GIT_CONFIG_VALUE_0"] == ""
        return {"event_name": "PreToolUse", "budget_seconds": 0.75, "payload": json.loads(raw)}

    monkeypatch.setattr(native_payload_facts, "runtime_answer", answer)
    assert native_cli_hook_input(raw_text=raw, started_at=start) == (
        json.loads(raw),
        CliAdmission("PreToolUse", 100.75, None),
    )


@pytest.mark.parametrize("current_time", [109.0, 110.0])
def test_cli_input_fallback_uses_the_existing_admission_window(monkeypatch, current_time):
    monkeypatch.setattr(native_payload_facts, "runtime_answer", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(native_payload_facts.time, "monotonic", lambda: current_time)

    result = native_cli_hook_input(raw_text="{}", started_at=100.0)

    assert result == ({}, CliAdmission("PreToolUse", current_time, None))


def test_a_short_escaped_hint_bounds_cli_input_even_if_the_runtime_is_cold(monkeypatch):
    raw = r'{"hook_event_name":"PostToolUse","guard_remain\u0069ng_ms":300}'

    def answer(_feature, _command, _request, **kwargs):
        assert kwargs["deadline"] == 100.3
        return None

    monkeypatch.setattr(native_payload_facts, "runtime_answer", answer)
    monkeypatch.setattr(native_payload_facts.time, "monotonic", lambda: 100.4)

    assert native_cli_hook_input(raw_text=raw, started_at=100.0) == (
        {"hook_event_name": "PostToolUse"},
        CliAdmission(None, 100.3, None),
    )


@pytest.mark.parametrize("event", ["Stop", "PreToolUse"])
def test_cli_lookup_timeout_retains_the_event_without_a_budget_hint(monkeypatch, event):
    raw = json.dumps({"hook_event_name": event, "tool_input": {"command": "git status"}})

    def answer(_feature, _command, _request, **kwargs):
        assert kwargs["deadline"] == 110.0
        return None

    monkeypatch.setattr(native_payload_facts, "runtime_answer", answer)
    monkeypatch.setattr(native_payload_facts.time, "monotonic", lambda: 110.0)

    assert native_cli_hook_input(raw_text=raw, started_at=100.0) == (
        {"hook_event_name": event},
        CliAdmission(None, 110.0, None),
    )


def test_missing_native_projection_preserves_names_without_granting_exemptions(monkeypatch):
    monkeypatch.setenv("GIT_PAGER", "cat")
    monkeypatch.setenv("NODE_OPTIONS", "--no-warnings")
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "yes")
    monkeypatch.setenv("LD_LIBRARY_PATH", "/fixture/lib")
    monkeypatch.setattr(native_payload_facts, "runtime_answer", lambda *args, **kwargs: None)

    stamp = collect_hook_execution_environment()
    assert {"GIT_PAGER", "NODE_OPTIONS", "GIT_CONFIG_NOSYSTEM", "LD_LIBRARY_PATH"} <= set(stamp["environment_names"])
    assert stamp["git_pager_disabled"] is False
    assert stamp["git_config_no_system"] is False
    assert stamp["library_search_paths"] == {}
    assert "node_options_inert" not in stamp


@pytest.mark.parametrize("selection", [True, False, "yes"])
def test_workspace_comes_from_the_admission_reply(monkeypatch, tmp_path, selection):
    def answer(_feature, _command, request, **_kwargs):
        assert request["cwd"] == str(tmp_path)
        return {"event_name": "PreToolUse", "budget_seconds": 2, "use_payload_cwd": selection}

    monkeypatch.setattr(native_payload_facts, "runtime_answer", answer)
    result = native_cli_hook_admission({"cwd": str(tmp_path)}, started_at=100.0)
    assert result.workspace == (tmp_path if selection is True else None)
    assert result.deadline == (102.0 if isinstance(selection, bool) else 100.0)


@pytest.mark.parametrize("relative", [False, True])
def test_legacy_workspace_requires_an_absolute_path(monkeypatch, tmp_path, relative):
    facts = {"event_name": "PreToolUse", "budget_seconds": 2}
    monkeypatch.setattr(native_payload_facts, "runtime_answer", lambda *_a, **_kw: facts)
    cwd = "relative" if relative else str(tmp_path)
    admission = native_cli_hook_admission({"cwd": cwd}, started_at=100.0)
    assert admission.workspace == (None if relative else tmp_path)
    assert admission.deadline == 102.0

    facts["use_payload_cwd"] = True
    assert native_cli_hook_admission({"cwd": "relative"}, started_at=100.0).deadline == 100.0


def test_workspace_preserves_undecodable_os_bytes(monkeypatch, tmp_path):
    cwd = str(tmp_path / "dir\udcff")

    def answer(_feature, _command, request, **_kwargs):
        request["cwd"].encode("utf-8")
        return {"event_name": "PreToolUse", "budget_seconds": 2, "use_payload_cwd": True}

    monkeypatch.setattr(native_payload_facts, "runtime_answer", answer)
    assert native_cli_hook_admission({"cwd": cwd}, started_at=100.0).workspace == Path(cwd)


@pytest.mark.usefixtures("approval_questionnaire_mode")
@pytest.mark.parametrize("explicit", [True, False])
def test_cli_workspace_uses_the_admitted_selection_unless_overridden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, explicit: bool
) -> None:
    guard = tmp_path / "guard"
    override = tmp_path / "override" if explicit else None
    admitted = tmp_path / "admitted"
    seen = []
    monkeypatch.setattr(
        commands_hook_native_authority, "try_native_hook_authority", lambda **kw: seen.append(kw["workspace"]) or {}
    )
    monkeypatch.setattr(commands_hook_native_authority, "emit_hook_review", lambda *_a, **_kw: 0)
    commands_hook_native_authority.route_native_hook(
        argparse.Namespace(harness="cursor"),
        context=HarnessContext(tmp_path, override, guard),
        payload={"cwd": str(tmp_path / "unselected")},
        runtime_workspace=override,
        store=GuardStore(guard),
        admission=CliAdmission("PreToolUse", commands_hook_native_authority.time.monotonic() + 5.0, None, admitted),
    )
    assert seen == [override or admitted]


@pytest.mark.usefixtures("approval_questionnaire_mode")
@pytest.mark.parametrize("admitted_harness", [None, "cursor"])
def test_cli_frames_raw_payload_before_harness_normalization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    admitted_harness: str | None,
) -> None:
    raw_payload: dict[str, object] = {
        "event": "beforeShellExecution",
        "command": "npm test",
        "toolInput": {"command": "npm test"},
    }
    context = HarnessContext(tmp_path / "home", tmp_path / "workspace", tmp_path / "guard-home")
    store = GuardStore(context.guard_home)
    config = GuardConfig(guard_home=context.guard_home, workspace=context.workspace_dir)
    args = argparse.Namespace(harness="claude-code", runtime_harness="grok", event_file=None, json=True)
    seen: dict[str, object] = {}

    monkeypatch.setattr(commands_hook, "_require_guard_context", lambda _value: context)
    monkeypatch.setattr(commands_hook, "_require_guard_store", lambda _value: store)
    monkeypatch.setattr(commands_hook, "_require_guard_config", lambda _value: config)

    def attribute_harness(requested: str) -> str:
        assert admitted_harness is None
        assert requested == "claude-code"
        return "cursor"

    def route_native(routed: argparse.Namespace, **kwargs: object) -> int:
        assert routed.harness == "cursor"
        seen["payload"] = kwargs["payload"]
        seen["admission"] = kwargs["admission"]
        return 17

    admission = CliAdmission("PreToolUse", 105.0, None, resolved_harness=admitted_harness)
    monkeypatch.setattr(commands_hook, "resolve_runtime_hook_harness", attribute_harness)
    monkeypatch.setattr(commands_hook, "native_cli_hook_input", lambda **_kwargs: (raw_payload, admission))
    monkeypatch.setattr(commands_hook, "route_native_hook", route_native)

    result = commands_hook._run_guard_hook_command(
        args,
        guard_home=context.guard_home,
        workspace=context.workspace_dir,
        context=context,
        store=store,
        config=config,
        input_text=json.dumps(raw_payload),
    )

    assert result == 17
    assert seen == {"payload": raw_payload, "admission": admission}
