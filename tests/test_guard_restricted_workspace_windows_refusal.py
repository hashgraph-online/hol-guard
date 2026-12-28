"""What the agent is told when native authority reads no Windows command list."""

from __future__ import annotations

import pytest

from codex_plugin_scanner.guard.runtime import contained_test_hook as sink
from codex_plugin_scanner.guard.runtime.contained_wrapper import OutputFilter
from codex_plugin_scanner.guard.runtime.restricted_pytest_model import RestrictedPytestError
from tests.test_guard_restricted_workspace_windows import (
    RECEIPT,
    _run,
    _run_from_a_workspace_receipt,
    windows_sink,  # noqa: F401
)


def test_a_runtime_that_answers_late_once_is_asked_again(windows_sink):  # noqa: F811
    state, launches, call, root = windows_sink
    state["silent"] = 1
    state["steps"] = [_run(root, "")]
    state["codes"] = [0]
    assert call() == 0
    assert state["prepares"] == 2
    assert len(launches) == 1


def test_a_runtime_that_never_answers_stops_the_command_instead_of_other_routes(windows_sink):  # noqa: F811
    state, launches, call, root = windows_sink
    state["silent"] = 2
    state["steps"] = [_run(root, "")]
    with pytest.raises(RestrictedPytestError, match="did not answer in time"):
        call()
    assert state["prepares"] == 2
    assert launches == []


def test_the_reason_the_runtime_gave_reaches_the_agent(windows_sink):  # noqa: F811
    state, launches, _, root = windows_sink
    state["refuse"] = True
    with pytest.raises(RestrictedPytestError) as refused:
        _run_from_a_workspace_receipt(root)
    assert str(refused.value).endswith("so it was not started. not a list")
    assert refused.value.reason_code == "pytest_restricted_invalid_command"
    assert launches == []


def test_a_refusal_is_not_asked_again(windows_sink):  # noqa: F811
    state, launches, call, _ = windows_sink
    state["refuse"] = True
    assert call() is None
    assert state["prepares"] == 1
    assert launches == []


def test_a_filtered_run_with_merged_errors_keeps_the_reason(windows_sink, monkeypatch):  # noqa: F811
    state, launches, _, root = windows_sink
    # The command as issued is asked first, then the run the filter reads.
    state["refuse"] = True
    piped = "pytest -q 2>&1 | head -5"
    state["reasons"] = {piped: "the filtered command", "pytest -q": "the run on its own"}

    def peel(command, **_):
        return ("pytest -q", root, OutputFilter("head", 5, True)) if command == piped else None

    def unplanned(_words):
        raise RestrictedPytestError("native_restricted_unavailable", "no single program")

    monkeypatch.setattr(sink, "contained_target", lambda *_, **__: None)
    monkeypatch.setattr(sink, "peel_contained_wrapper", peel)
    monkeypatch.setattr(sink, "wrapper_scope", lambda *_, **__: (root, "wrapped"))
    monkeypatch.setattr(sink, "anchored_sibling_root", lambda *_, **__: None)
    monkeypatch.setattr(sink, "command_words", lambda command: command.split())
    monkeypatch.setattr(sink, "_peel_for_receipt", lambda words: (words, {}, False))
    monkeypatch.setattr(sink, "read_program_preflight", unplanned)
    monkeypatch.setattr(sink, "settled_authority", lambda authorize, payload: RECEIPT)
    with pytest.raises(RestrictedPytestError) as refused:
        sink.run_authorized_contained_test(
            {"tool_name": "Bash", "tool_input": {"command": piped}},
            workspace=root,
            authorize=lambda payload: RECEIPT,
            timeout_seconds=60,
            home_dir=root,
        )
    assert str(refused.value).endswith("so it was not started. the run on its own")
    assert state["texts"] == [piped, "pytest -q"]
    assert launches == []
