"""A `cd`-peeled core reviewed in its directory is asked again as the call issued.

Asked from the `cd` target, native authority treats that directory as the
session root and cannot see a tool installed further up the checkout. The
Windows sink then asks the wrapped call again from the session folder, the way
the native sink does after planning; that answer must still name the route.
"""

from __future__ import annotations

import os
import shlex
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.runtime import contained_test_hook as sink
from codex_plugin_scanner.guard.runtime import restricted_node_tool
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError


@pytest.fixture(autouse=True)
def _off_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """These cases cover the routes after the Windows command-list check,
    which asks about the issued call first; they run them the same way on
    every host."""
    monkeypatch.setattr(sink.restricted_workspace_windows, "platform", "linux")


def required_profile() -> dict[str, object]:
    return {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_pytest_readonly_containment_required",
        "required_execution_profile": "pytest-readonly-v2",
    }


NODE_TOOL = {
    "decision": "deny",
    "policy_action": "sandbox-required",
    "reason_code": "native_node_tool_readonly_containment_required",
    "required_execution_profile": "node-tool-readonly-v1",
}
REVIEW = {**NODE_TOOL, "policy_action": "review", "reason_code": "native_command_review_required"}


@pytest.fixture(autouse=True)
def _peel_from_the_resident(native_contained_wrapper_runtime: Path) -> None:
    """Every peel here is the classifier's answer, asked of the session resident."""


@pytest.mark.parametrize("wrapped_answer", ["contained", "review", "block", "watch"])
def test_a_core_reviewed_in_its_directory_is_asked_again_as_the_wrapped_call(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, wrapped_answer: str
) -> None:
    """Asked from the `cd` target, the core cannot see a tool installed further up.

    The wrapped call, asked from the session folder, must still name the route;
    a review of the core never runs on its own, and a block of the core is final.
    """
    web = tmp_path / "web"
    web.mkdir()
    executed: list[object] = []
    seen: list[tuple[str, object]] = []
    monkeypatch.setattr(sink, "prepare_restricted_pytest", lambda *args, **kwargs: None)
    monkeypatch.setattr(sink, "run_restricted_pytest", lambda *args, **kwargs: executed.append(kwargs["cwd"]) or 0)
    issued = f"cd {web} && pytest -q"
    review = {**required_profile(), "policy_action": "review", "reason_code": "native_command_review_required"}
    answers = {
        "contained": required_profile(),
        "review": review,
        "block": {**review, "policy_action": "block"},
        "watch": {**required_profile(), "observe_mode": True},
    }
    asked_issued = 0

    def authorize(original):
        nonlocal asked_issued
        command, cwd = original["tool_input"]["command"], original.get("cwd")
        seen.append((command, cwd))
        if command == issued:
            asked_issued += 1
            # The first ask admits the wrapper; the re-ask is the case under test.
            return required_profile() if asked_issued == 1 else answers[wrapped_answer]
        return review

    original: dict[str, object] = {
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": {"command": issued},
        "cwd": str(tmp_path),
    }
    if wrapped_answer == "contained":
        assert (
            sink.run_authorized_contained_test(original, workspace=tmp_path, timeout_seconds=20, authorize=authorize)
            == 0
        )
        assert executed == [web.resolve()]
    else:
        with pytest.raises(RestrictedPytestError):
            sink.run_authorized_contained_test(original, workspace=tmp_path, timeout_seconds=20, authorize=authorize)
        assert executed == []
    assert seen == [(issued, str(tmp_path)), ("pytest -q", str(web.resolve())), (issued, str(tmp_path))]


def test_a_blocked_core_is_not_asked_again_as_the_wrapped_call(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    web = tmp_path / "web"
    web.mkdir()
    seen: list[str] = []
    monkeypatch.setattr(sink, "prepare_restricted_pytest", lambda *args, **kwargs: None)
    monkeypatch.setattr(sink, "run_restricted_pytest", lambda *args, **kwargs: pytest.fail("ran"))
    issued = f"cd {web} && pytest -q"

    def authorize(original):
        seen.append(original["tool_input"]["command"])
        if original["tool_input"]["command"] == issued:
            return required_profile()
        return {**required_profile(), "policy_action": "block", "reason_code": "native_command_blocked"}

    original: dict[str, object] = {
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": {"command": issued},
        "cwd": str(tmp_path),
    }
    with pytest.raises(RestrictedPytestError):
        sink.run_authorized_contained_test(original, workspace=tmp_path, timeout_seconds=20, authorize=authorize)
    assert seen == [issued, "pytest -q"]


@pytest.mark.parametrize("planned_answer", ["contained", "other-profile", "review"])
def test_a_node_tool_planned_in_its_directory_is_asked_again_from_the_session_folder(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, planned_answer: str
) -> None:
    """The planned argv names its entry by absolute path, so both folders ask the same run.

    The run itself keeps the `cd` target as its working directory, and the
    answer from the session folder must still name the node-tool route.
    """
    web = tmp_path / "packages" / "app"
    web.mkdir(parents=True)
    (web / "tsconfig.json").write_text("{}\n", encoding="utf-8")
    entry = tmp_path / "node_modules" / "typescript" / "bin" / "tsc"
    planned = ("/usr/bin/node", str(entry), "-p", "tsconfig.json")
    plan = SimpleNamespace(profile_version="node-tool-readonly-v1", command=planned, cwd=web.resolve())
    prepared: list[object] = []
    executed: list[object] = []

    def prepare(command, *, workspace, cwd, home_dir):
        prepared.append(cwd)
        return plan

    monkeypatch.setattr(restricted_node_tool, "prepare_restricted_node_tool", prepare)
    monkeypatch.setattr(
        restricted_node_tool, "run_restricted_node_tool", lambda run, **kwargs: executed.append(run) or 0
    )
    issued = f"cd {web} && npx tsc -p tsconfig.json"
    planned_command = shlex.join(planned)
    # From the session folder, the configuration is named from the run's folder.
    anchored = shlex.join((*planned[:3], str(web.resolve() / "tsconfig.json")))
    answers = {
        "contained": NODE_TOOL,
        "other-profile": {**NODE_TOOL, "required_execution_profile": "pytest-readonly-v2"},
        "review": REVIEW,
    }
    seen: list[tuple[str, object]] = []

    def authorize(original):
        command, cwd = original["tool_input"]["command"], original.get("cwd")
        seen.append((command, cwd))
        if command == issued:
            return NODE_TOOL
        if command == anchored and cwd == str(tmp_path):
            return answers[planned_answer]
        return REVIEW

    original: dict[str, object] = {
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": {"command": issued},
        "cwd": str(tmp_path),
    }
    if planned_answer == "contained":
        assert (
            sink.run_authorized_contained_test(original, workspace=tmp_path, timeout_seconds=20, authorize=authorize)
            == 0
        )
        assert executed == [plan]
    else:
        with pytest.raises(RestrictedPytestError):
            sink.run_authorized_contained_test(original, workspace=tmp_path, timeout_seconds=20, authorize=authorize)
        assert executed == []
    assert prepared == [web.resolve()]
    core = "npx tsc -p tsconfig.json"
    assert seen == [
        (issued, str(tmp_path)),
        (core, str(web.resolve())),
        (issued, str(tmp_path)),
        (planned_command, str(web.resolve())),
        (anchored, str(tmp_path)),
    ]


def test_a_call_without_its_own_folder_is_asked_again_from_the_workspace(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Oh My Pi sends no `cwd` for a call made in the session folder.

    Native authority then asks from the workspace, which is the session
    folder, so the wrapped call is still asked again there.
    """
    web = tmp_path / "packages" / "app"
    web.mkdir(parents=True)
    (web / "tsconfig.json").write_text("{}\n", encoding="utf-8")
    entry = tmp_path / "node_modules" / "typescript" / "bin" / "tsc"
    planned = ("/usr/bin/node", str(entry), "-p", "tsconfig.json")
    plan = SimpleNamespace(profile_version="node-tool-readonly-v1", command=planned, cwd=web.resolve())
    executed: list[object] = []
    monkeypatch.setattr(restricted_node_tool, "prepare_restricted_node_tool", lambda *args, **kwargs: plan)
    monkeypatch.setattr(
        restricted_node_tool, "run_restricted_node_tool", lambda run, **kwargs: executed.append(run) or 0
    )
    issued = f"cd {web} && npx tsc -p tsconfig.json"
    anchored = shlex.join((*planned[:3], str(web.resolve() / "tsconfig.json")))
    seen: list[tuple[str, object]] = []

    def authorize(original):
        command, cwd = original["tool_input"]["command"], original.get("cwd")
        seen.append((command, cwd))
        if command == issued and cwd is None:
            return NODE_TOOL
        if command == anchored and cwd is None:
            return NODE_TOOL
        return REVIEW

    original: dict[str, object] = {
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": {"command": issued},
    }
    assert (
        sink.run_authorized_contained_test(original, workspace=tmp_path, timeout_seconds=20, authorize=authorize) == 0
    )
    assert executed == [plan]
    assert (anchored, None) in seen

    # Asked from the workspace, a core that is reviewed there as well still
    # keeps its review.
    executed.clear()

    def reviewed(original):
        command = original["tool_input"]["command"]
        return NODE_TOOL if command == issued and "cwd" not in original else REVIEW

    with pytest.raises(RestrictedPytestError):
        sink.run_authorized_contained_test(original, workspace=tmp_path, timeout_seconds=20, authorize=reviewed)
    assert executed == []


def test_only_words_naming_a_path_in_the_run_folder_are_anchored(tmp_path: Path) -> None:
    """Subcommands and plain flag values stay as issued; real files are anchored."""
    (tmp_path / "tsconfig.json").write_text("{}\n", encoding="utf-8")
    argv = ("vite", "build", "--target", "es2020", "--module=esnext", "-p", "tsconfig.json", "--config=tsconfig.json")
    plan = sink.authorization_plan("anchor", argv, kind="node_tool", plan=str(tmp_path))
    assert shlex.split(plan.command) == [
        "vite",
        "build",
        "--target",
        "es2020",
        "--module=esnext",
        "-p",
        str(tmp_path / "tsconfig.json"),
        f"--config={tmp_path / 'tsconfig.json'}",
    ]


@pytest.mark.skipif(os.name != "posix", reason="only POSIX hosts root a run at the project it enters")
@pytest.mark.parametrize("entered", ["", "packages/app"])
def test_a_read_only_run_entered_from_above_is_planned_in_the_project_it_enters(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, entered: str
) -> None:
    """A session open on a folder of projects is no workspace a planner accepts.

    The run belongs to the one project the command enters, wherever in it the
    `cd` ends, and stays the read-only one the receipt was given for.
    """
    above = tmp_path / "projects"
    project = above / "app"
    (project / ".git").mkdir(parents=True)
    (above / "other" / ".git").mkdir(parents=True)
    folder = project / entered
    folder.mkdir(parents=True, exist_ok=True)
    planned: list[tuple[Path, Path]] = []
    executed: list[object] = []
    plan = SimpleNamespace(
        profile_version="node-tool-readonly-v1", command=("/usr/bin/node", "tsc", "--noEmit"), cwd=folder.resolve()
    )

    def prepare(command, *, workspace, cwd, home_dir):
        planned.append((workspace, cwd))
        return plan

    monkeypatch.setattr(restricted_node_tool, "prepare_restricted_node_tool", prepare)
    monkeypatch.setattr(
        restricted_node_tool, "run_restricted_node_tool", lambda run, **kwargs: executed.append(run) or 0
    )
    monkeypatch.setattr(sink, "run_workspace_contained", lambda *args, **kwargs: pytest.fail("ran read-write"))
    original: dict[str, object] = {
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": {"command": f"cd {folder} && npx tsc --noEmit"},
        "cwd": str(above),
    }
    result = sink.run_authorized_contained_test(
        original, workspace=above, timeout_seconds=20, authorize=lambda _: NODE_TOOL, home_dir=tmp_path
    )
    assert result == 0
    assert planned == [(project.resolve(), folder.resolve())]
    assert executed == [plan]
