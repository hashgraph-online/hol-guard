"""A list the Windows box takes whole starts the runtime once, or does not run."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.runtime import restricted_workspace_windows as windows
from codex_plugin_scanner.guard.runtime.restricted_pytest_model import RestrictedPytestError
from codex_plugin_scanner.guard.runtime.restricted_workspace_grant_lookup import grant_store
from tests.test_guard_restricted_workspace_windows import _enter, _run, windows_sink  # noqa: F401


def test_a_boxed_list_starts_the_runtime_once_and_no_step(windows_sink):  # noqa: F811
    state, launches, call, root = windows_sink
    argv = ["C:/guard/hol-guard-runtime.exe", "contained-box-windows", "--", "cmd"]
    state["box"] = {"argv": argv, "timeout_seconds": 420}
    state["steps"] = [_run(root, "", link="first"), _run(root, "", link="and")]
    state["codes"] = [126]
    # A box that refuses is the command's own status, never a second try on the live tree.
    assert call() == 126
    assert [(launch["argv"], launch["cwd"], launch["timeout"]) for launch in launches] == [(argv, root, 420)]


@pytest.mark.parametrize(
    "box",
    [
        None,
        {},
        {"argv": ["C:/other.exe", "whoami"], "timeout_seconds": 60},
        {"argv": ["C:/guard.exe", "contained-box-windows"], "timeout_seconds": 0},
    ],
)
def test_a_box_that_cannot_be_read_runs_nothing(windows_sink, box):  # noqa: F811
    state, launches, call, root = windows_sink
    state["box"] = box
    state["steps"] = [_run(root, "", link="first")]
    with pytest.raises(RestrictedPytestError):
        call()
    assert launches == []


def test_a_list_that_entered_unproven_is_boxed_or_not_run(windows_sink, monkeypatch):  # noqa: F811
    state, launches, call, root = windows_sink
    evidence = windows.workspace_evidence
    monkeypatch.setattr(
        windows,
        "workspace_evidence",
        lambda role, *args, **kwargs: "boxed" if role == "chain" else evidence(role, *args, **kwargs),
    )
    argv = ["C:/guard/hol-guard-runtime.exe", "contained-box-windows", "--", "cmd"]
    state["box"] = {"argv": argv, "timeout_seconds": 420}
    state["steps"] = [_run(root, "", link="first")]
    state["codes"] = [0]
    assert call() == 0
    assert state["fields"]["boxed"] is True
    assert [launch["argv"] for launch in launches] == [argv]
    # A plan with steps but no box would run them on the live tree.
    del state["box"]
    with pytest.raises(RestrictedPytestError):
        call()
    # Nor may the caller's other routes take what native authority refused.
    state["refuse"] = True
    with pytest.raises(RestrictedPytestError, match="not a list"):
        call()
    assert len(launches) == 1


def test_only_a_run_with_a_known_harness_asks_for_its_switch(windows_sink):  # noqa: F811
    state, _launches, call, root = windows_sink
    state["steps"] = [_enter(root, "", link="first")]
    assert call() == 0
    assert set(state["fields"]) == {"text", "workspace", "home"}
    # Guard's own folder is named even then: no copied project may hold it.
    with grant_store(SimpleNamespace(guard_home=root / "guard")):
        assert call() == 0
    assert set(state["fields"]) == {"text", "workspace", "home", "guard_home"}
    with grant_store(SimpleNamespace(guard_home=root / "guard"), harness="claude-code"):
        assert call() == 0
    assert state["fields"]["harness"] == "claude-code"
    assert state["fields"]["guard_home"] == (root / "guard").resolve()
    assert state["fields"]["timeout_seconds"] == 60
