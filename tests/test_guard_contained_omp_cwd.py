"""Contained runs of Oh My Pi `bash` calls that name a `cwd` argument."""

from __future__ import annotations

import os
import shlex
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_restricted_pytest
from codex_plugin_scanner.guard.runtime import contained_test_hook as sink
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX-only execution sink")

COMMAND = "python3 -m pytest -q"


def required_profile() -> dict[str, object]:
    return {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_pytest_readonly_containment_required",
        "required_execution_profile": "pytest-readonly-v2",
    }


def call(cwd: object, **extra: object) -> dict[str, object]:
    return {
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": {"command": COMMAND, "cwd": cwd},
        **extra,
    }


def session(tmp_path: Path) -> tuple[Path, Path, Path]:
    """A session folder holding a checkout, and a linked worktree beside it."""
    home = tmp_path / "home"
    workspace = home / "org"
    (workspace / "app" / ".git").mkdir(parents=True)
    worktree = home / "app-fix"
    worktree.mkdir()
    (worktree / ".git").write_text("gitdir: /nonexistent\n")
    return home.resolve(), workspace.resolve(), worktree.resolve()


def test_directory_plan_requires_a_native_absolute_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    home, workspace, worktree = session(tmp_path)
    answer: dict[str, object] = {"root": str(worktree), "reauthorize_root": True, "command": "cd target && pytest"}

    def resolve(operation: str, fields: dict[str, object], expected: type) -> dict[str, object]:
        assert operation == "contained_scope_receipt"
        assert fields.pop("scope") == "directory"
        assert fields.pop("receipt") == workspace_profile()
        assert fields == {"cwd": "target", "workspace": workspace, "home": home, "command": COMMAND}
        assert expected is dict
        return answer

    monkeypatch.setattr(native_restricted_pytest, "restricted_native", resolve)
    root, bounded, rooted, changed = sink.directory_plan(
        call("target"), receipt=workspace_profile(), workspace=workspace, home=home
    )
    assert root == worktree and bounded
    assert rooted["tool_input"] == {"command": COMMAND}
    assert changed["tool_input"] == {"command": answer["command"]}
    answer["root"] = "relative"
    with pytest.raises(RestrictedPytestError):
        sink.directory_plan(call("target"), receipt=workspace_profile(), workspace=workspace, home=home)


def run(monkeypatch: pytest.MonkeyPatch, original: dict[str, object], workspace: Path, home: Path, response=None):
    """Run the sink and return the commands it authorized and where it prepared the test."""
    authorized: list[str] = []
    prepared: list[tuple[Path, Path]] = []
    monkeypatch.setattr(
        sink,
        "prepare_restricted_pytest",
        lambda argv, *, workspace, cwd, read_only_workspace, home_dir=None: prepared.append((workspace, cwd)),
    )
    monkeypatch.setattr(sink, "run_restricted_pytest", lambda *args, **kwargs: 0)

    def authorize(payload: dict[str, object]) -> dict[str, object]:
        tool_input = payload["tool_input"]
        assert isinstance(tool_input, dict)
        authorized.append(tool_input["command"])
        assert "cwd" not in tool_input or len(authorized) == 1
        return response or required_profile()

    exit_code = sink.run_authorized_contained_test(
        original, workspace=workspace, timeout_seconds=20, authorize=authorize, home_dir=home
    )
    return exit_code, authorized, prepared


def test_a_worktree_beside_the_session_folder_becomes_the_run_root(monkeypatch, tmp_path) -> None:
    home, workspace, worktree = session(tmp_path)
    for spelled in (str(worktree), "../app-fix", "~/app-fix"):
        exit_code, authorized, prepared = run(monkeypatch, call(spelled), workspace, home)
        assert exit_code == 0
        # The call as issued, then the explicit cd form, then the test in the worktree.
        assert authorized == [COMMAND, f"cd {shlex.quote(str(worktree))} && {COMMAND}", COMMAND]
        assert prepared == [(worktree, worktree)]


def test_a_folder_inside_the_session_runs_there(monkeypatch, tmp_path) -> None:
    home, workspace, _worktree = session(tmp_path)
    (workspace / ".git").mkdir()
    exit_code, authorized, prepared = run(monkeypatch, call("app"), workspace, home)
    assert exit_code == 0
    assert authorized[1] == f"cd {shlex.quote(str(workspace / 'app'))} && {COMMAND}"
    assert prepared == [(workspace, workspace / "app")]


def test_a_project_in_a_session_folder_of_projects_is_the_run_root(monkeypatch, tmp_path) -> None:
    """The session folder holds no project of its own, so no sandbox starts there."""
    home, workspace, _worktree = session(tmp_path)
    exit_code, authorized, prepared = run(monkeypatch, call("app"), workspace, home)
    assert exit_code == 0
    assert authorized[1] == f"cd {shlex.quote(str(workspace / 'app'))} && {COMMAND}"
    assert prepared == [(workspace / "app", workspace / "app")]


@pytest.mark.parametrize("spelled", ["", ".", "/", "//", "./"])
def test_the_session_folder_itself_needs_no_directory_change(monkeypatch, tmp_path, spelled: str) -> None:
    home, workspace, _worktree = session(tmp_path)
    exit_code, authorized, prepared = run(monkeypatch, call(spelled), workspace, home)
    assert exit_code == 0
    assert authorized == [COMMAND, COMMAND]
    assert prepared == [(workspace, workspace)]


@pytest.mark.parametrize(
    "spelled",
    [
        "missing",
        "~other/app",
        "@app",
        ":app",
        "file:app",
        "https://example.com/app",
        "app\\x",
        "app\N{NO-BREAK SPACE}x",
        3,
        None,
    ],
)
def test_forms_the_host_rewrites_or_cannot_run_never_start(monkeypatch, tmp_path, spelled: object) -> None:
    home, workspace, _worktree = session(tmp_path)
    with pytest.raises(RestrictedPytestError):
        run(monkeypatch, call(spelled), workspace, home)


def test_a_file_named_as_the_directory_never_starts(monkeypatch, tmp_path) -> None:
    home, workspace, _worktree = session(tmp_path)
    (workspace / "notes.txt").write_text("x\n")
    with pytest.raises(RestrictedPytestError):
        run(monkeypatch, call("notes.txt"), workspace, home)


def test_the_call_as_issued_must_carry_the_receipt(monkeypatch, tmp_path) -> None:
    home, workspace, worktree = session(tmp_path)
    blocked = {**required_profile(), "policy_action": "review"}
    with pytest.raises(RestrictedPytestError):
        run(monkeypatch, call(str(worktree)), workspace, home, response=blocked)


def test_a_second_copy_of_the_input_is_rejected(monkeypatch, tmp_path) -> None:
    home, workspace, worktree = session(tmp_path)
    original = call(str(worktree), arguments={"command": COMMAND, "cwd": str(workspace)})
    with pytest.raises(RestrictedPytestError):
        run(monkeypatch, original, workspace, home)


def workspace_profile() -> dict[str, object]:
    return {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
        "command_binding_digest": "sha256:" + "0" * 64,
    }


def run_rooted(monkeypatch: pytest.MonkeyPatch, original: dict[str, object], workspace: Path, home: Path, verdict):
    """Run the sink with a workspace sandbox receipt for the call as issued."""
    authorized: list[tuple[str, object, bool]] = []
    launched: list[tuple[dict[str, object], Path, Path]] = []

    def launch(
        payload, *, workspace, cwd, authorize, first_receipt, home_dir, timeout_seconds, merge_stderr, refusals=None
    ):
        launched.append((payload, workspace, cwd))
        return 0

    monkeypatch.setattr(sink, "run_workspace_contained", launch)

    def authorize(payload: dict[str, object]) -> dict[str, object]:
        tool_input = payload["tool_input"]
        assert isinstance(tool_input, dict)
        authorized.append((tool_input["command"], payload.get("cwd"), "cwd" in tool_input))
        return workspace_profile() if len(authorized) == 1 else verdict(payload)

    exit_code = sink.run_authorized_contained_test(
        original, workspace=workspace, timeout_seconds=20, authorize=authorize, home_dir=home
    )
    return exit_code, authorized, launched


def test_a_workspace_sandbox_chosen_inside_cwd_runs_there_as_issued(monkeypatch, tmp_path) -> None:
    home, workspace, worktree = session(tmp_path)
    original = {**call(str(worktree)), "cwd": str(workspace)}
    exit_code, authorized, launched = run_rooted(
        monkeypatch, original, workspace, home, lambda _payload: workspace_profile()
    )
    assert exit_code == 0
    # The call as issued, then the same text judged from the worktree itself.
    assert authorized == [(COMMAND, str(workspace), True), (COMMAND, str(worktree), False)]
    [(payload, root, cwd)] = launched
    assert isinstance(payload["tool_input"], dict)
    assert (root, cwd) == (worktree, worktree)
    assert payload["cwd"] == str(worktree) and payload["tool_input"] == {"command": COMMAND}


def test_a_rooted_question_that_loses_the_sandbox_keeps_the_directory_change(monkeypatch, tmp_path) -> None:
    home, workspace, worktree = session(tmp_path)
    original = {**call(str(worktree)), "cwd": str(workspace)}
    with pytest.raises(RestrictedPytestError):
        run_rooted(
            monkeypatch,
            original,
            workspace,
            home,
            lambda _payload: {**workspace_profile(), "policy_action": "review"},
        )


@pytest.mark.parametrize("directory", ["~", "plain"])
def test_a_cwd_outside_any_project_never_roots_the_sandbox(monkeypatch, tmp_path, directory: str) -> None:
    home, workspace, _worktree = session(tmp_path)
    (home / "plain").mkdir()
    cwd = directory if directory == "~" else str(home / directory)
    original = {**call(cwd), "cwd": str(workspace)}
    authorized: list[object] = []
    launched: list[Path] = []

    def launch(
        payload, *, workspace, cwd, authorize, first_receipt, home_dir, timeout_seconds, merge_stderr, refusals=None
    ):
        launched.append(workspace)
        return 0

    def authorize(payload: dict[str, object]) -> dict[str, object]:
        authorized.append(payload.get("cwd"))
        return workspace_profile()

    monkeypatch.setattr(sink, "run_workspace_contained", launch)
    sink.run_authorized_contained_test(
        original, workspace=workspace, timeout_seconds=20, authorize=authorize, home_dir=home
    )
    # Never asked rooted at, nor sandboxed in, a directory outside the
    # workspace and every sibling repository: the sandbox stays the workspace.
    assert authorized and all(asked == str(workspace) for asked in authorized)
    assert launched and all(root == workspace for root in launched)


HOME_LAUNCHER = "cd app && ~/.bun/bin/bun build.js 2>&1 | tail -15"


@pytest.mark.parametrize("own_project", [True, False], ids=["a-project", "a-folder-of-projects"])
def test_a_home_spelled_launcher_rooted_at_cwd_runs_as_its_projection(monkeypatch, tmp_path, own_project: bool) -> None:
    home, workspace, _worktree = session(tmp_path)
    if own_project:
        (workspace / "package.json").write_text("{}\n")
    launcher = home / ".bun/bin/bun"
    launcher.parent.mkdir(parents=True)
    launcher.write_text("#!/bin/sh\n")
    launcher.chmod(0o755)
    (workspace / "app/build.js").write_text("\n")
    original: dict[str, object] = {
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": {"command": HOME_LAUNCHER, "cwd": str(workspace), "timeout": 3600},
        "cwd": str(workspace),
    }
    exit_code, authorized, launched = run_rooted(
        monkeypatch, original, workspace, home, lambda _payload: workspace_profile()
    )
    assert exit_code == 0
    projected = f"cd app && {launcher} build.js 2>&1 | tail -15"
    # The workspace planner refuses the home-spelled text, so the sandbox must
    # be asked about, and run, the projection the pre-tool pass answered for.
    root = workspace
    if not own_project:
        # A session folder that only holds projects gives way to the one
        # project the command enters, so the sandbox covers that one alone.
        projected, root = f"{launcher} build.js", workspace / "app"
    assert authorized[-1] == (projected, str(root), False)
    [(payload, launched_root, cwd)] = launched
    assert isinstance(payload["tool_input"], dict)
    assert (launched_root, cwd) == (root, root)
    assert payload["tool_input"]["command"] == projected


@pytest.mark.parametrize("cwd_argument", [True, False], ids=["session-cwd", "no-cwd"])
def test_a_sibling_cd_sequence_runs_from_the_sibling_root(monkeypatch, tmp_path, cwd_argument: bool) -> None:
    home, workspace, _worktree = session(tmp_path)
    sibling = home / "other-project"
    (sibling / ".git").mkdir(parents=True)
    command = (
        f"cd {sibling} && node node_modules/jest/bin/jest.js 2>&1 | head -20; "
        "node node_modules/jest/bin/jest.js --ci 2>&1 | tail -5"
    )
    tool_input: dict[str, object] = {"command": command, "timeout": 3600}
    if cwd_argument:
        tool_input["cwd"] = str(workspace)
    original: dict[str, object] = {"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_input": tool_input}
    exit_code, _authorized, launched = run_rooted(
        monkeypatch, original, workspace, home, lambda _payload: workspace_profile()
    )
    assert exit_code == 0
    # The workspace planner refuses a `cd` out of the session folder, so the
    # call must reach it peeled and rooted at the sibling repository, with or
    # without a `cwd` argument naming the session folder.
    [(payload, root, cwd)] = launched
    assert isinstance(payload["tool_input"], dict)
    assert (root, cwd) == (sibling, sibling)
    assert not payload["tool_input"]["command"].startswith("cd ")
