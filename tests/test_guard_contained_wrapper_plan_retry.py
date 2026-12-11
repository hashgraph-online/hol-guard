"""A resident that is between states must not move a sibling-anchored run to the session root.

The classifier anchors `bun <sibling>/node_modules/jest/bin/jest.js ...` in the
sibling repository, because the sandbox rooted at the session workspace has no
shape for a command that reads outside it. The sink learns that root by asking
the resident, and on a loaded host the ask can come back unavailable once. The
sink read that as "nothing anchored" and planned the call from the session
workspace, which refused a call the classifier had just routed to it.
"""

from __future__ import annotations

import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_contained_wrapper_plan as plan_module
from codex_plugin_scanner.guard.runtime import contained_test_hook as sink
from codex_plugin_scanner.guard.runtime.contained_wrapper import anchored_sibling_root


def sibling_home(tmp_path: Path) -> tuple[Path, Path, Path, str]:
    home = tmp_path / "home"
    workspace = home / "project"
    sibling = home / "other-project"
    entry = sibling / "node_modules" / "jest" / "bin" / "jest.js"
    for directory in (workspace / ".git", sibling / ".git", entry.parent):
        directory.mkdir(parents=True)
    entry.write_text("")
    (sibling / "jest.config.js").write_text("")
    return home, workspace, sibling, f"bun {entry} --config {sibling / 'jest.config.js'}"


def resident_answering_after_one_miss(monkeypatch: pytest.MonkeyPatch, sibling: Path) -> list[str]:
    """A resident whose first reply never arrives, then answers as the classifier does.

    The classifier anchors the whole command in the sibling repository and
    peels nothing, so every later ask is answered with that one root.
    """
    asks: list[str] = []

    def request(*, operation: str, request: dict[str, object], **_kwargs: object) -> dict[str, object] | None:
        asks.append(str(request["command"]))
        if len(asks) == 1:
            return None
        return {"plan": None, "refusal": None, "anchored_sibling_root": str(sibling.resolve())}

    monkeypatch.setattr(plan_module, "_resident_request", request)
    monkeypatch.setattr(plan_module, "_resolve_digest_home", lambda _guard_home: sibling)
    monkeypatch.setattr(plan_module, "ensure_resident_prerequisite", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(plan_module, "_payload", lambda response, _wire, _home: response)
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)
    return asks


def test_an_unavailable_resident_is_asked_again_for_the_anchored_root(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    home, workspace, sibling, command = sibling_home(tmp_path)
    resident_answering_after_one_miss(monkeypatch, sibling)
    assert anchored_sibling_root(command, workspace=workspace, cwd=workspace, home=home) == sibling.resolve()


def test_sink_runs_a_sibling_jest_entry_from_the_sibling_after_one_unavailable_answer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    home, workspace, sibling, command = sibling_home(tmp_path)
    asks = resident_answering_after_one_miss(monkeypatch, sibling)
    runs: list[Path] = []
    monkeypatch.setattr(sink, "receipt_matches", lambda receipt: receipt == {"profile": "workspace"})
    monkeypatch.setattr(
        sink, "run_workspace_contained", lambda payload, **kwargs: runs.append(kwargs["workspace"]) or 0
    )
    payload = {"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_input": {"command": command}}
    assert (
        sink.run_authorized_contained_test(
            payload,
            workspace=workspace,
            timeout_seconds=20,
            authorize=lambda _payload: {"profile": "workspace"},
            home_dir=home,
        )
        == 0
    )
    assert len(asks) >= 2
    assert runs == [sibling.resolve()]


def test_a_resident_that_stays_unavailable_still_anchors_no_root(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    home, workspace, sibling, command = sibling_home(tmp_path)
    asks: list[str] = []
    monkeypatch.setattr(plan_module, "_resident_request", lambda **kwargs: asks.append("ask") or None)
    monkeypatch.setattr(plan_module, "_resolve_digest_home", lambda _guard_home: sibling)
    monkeypatch.setattr(plan_module, "ensure_resident_prerequisite", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)
    assert anchored_sibling_root(command, workspace=workspace, cwd=workspace, home=home) is None
    assert 1 < len(asks) <= 3


def test_a_slow_unavailable_answer_is_not_asked_again(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """An ask that already waited past the retry window raises at once, without a pause."""
    home, workspace, sibling, command = sibling_home(tmp_path)
    clock = iter([0.0, plan_module._RETRY_WITHIN_SECONDS + 1.0])
    slept: list[float] = []
    asks: list[str] = []
    monkeypatch.setattr(plan_module, "time", SimpleNamespace(monotonic=lambda: next(clock), sleep=slept.append))
    monkeypatch.setattr(plan_module, "_resident_request", lambda **kwargs: asks.append("ask") or None)
    monkeypatch.setattr(plan_module, "_resolve_digest_home", lambda _guard_home: sibling)
    monkeypatch.setattr(plan_module, "ensure_resident_prerequisite", lambda *_args, **_kwargs: True)
    with pytest.raises(plan_module.ContainedWrapperPlanUnavailableError):
        plan_module.native_contained_wrapper_plan(command, workspace=workspace, cwd=workspace, home=home)
    assert asks == ["ask"]
    assert slept == []
