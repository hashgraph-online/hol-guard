"""The Windows sink walks the command list native authority read into steps."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime import restricted_workspace_windows as windows
from codex_plugin_scanner.guard.runtime import restricted_workspace_windows_prepare as windows_prepare
from codex_plugin_scanner.guard.runtime.restricted_pytest_model import (
    PYTEST_READ_ONLY_PROFILE_VERSION,
    PYTHON_EVAL_READ_ONLY_PROFILE_VERSION,
    RestrictedPytestError,
)
from codex_plugin_scanner.guard.runtime.restricted_workspace import WORKSPACE_PROFILE, WORKSPACE_REASON
from tests.restricted_native_clients import CLAUDE_ALLOW, stub_receipt_routes

RECEIPT = {
    "decision": "deny",
    "policy_action": "sandbox-required",
    "reason_code": WORKSPACE_REASON,
    "required_execution_profile": WORKSPACE_PROFILE,
    "command_binding_digest": "digest",
    "reason": "contained",
}


def _plan(root: Path, name: str) -> dict[str, object]:
    return {
        "profile_version": WORKSPACE_PROFILE,
        "backend": "windows-appcontainer",
        "backend_executable": "C:/guard/hol-guard-runtime.exe",
        "workspace": str(root),
        "cwd": str(root / name),
        "command": ["C:/node/node.exe", "node_modules/tool.js"],
    }


def _run(
    root: Path,
    name: str,
    *,
    link: str = "first",
    output=None,
    stderr: str = "keep",
    redirect: Path | None = None,
    scratch_log: bool | None = None,
) -> dict[str, object]:
    step = {"link": link, "kind": "run", "plan": _plan(root, name), "stderr": stderr, "output": output}
    if redirect is not None:
        step["redirect"] = str(redirect)
    if scratch_log is not None:
        step["scratch_log"] = scratch_log
    return step


def _enter(root: Path, name: str, *, link: str = "and", announce: bool = False) -> dict[str, object]:
    (root / name).mkdir(parents=True, exist_ok=True)
    return {"link": link, "kind": "enter", "directory": str(root / name), "announce": announce}


@pytest.fixture
def windows_sink(monkeypatch, tmp_path, native_hook_force):
    monkeypatch.setattr(windows, "platform", "win32")
    launches: list[dict[str, object]] = []
    state: dict[str, object] = {"steps": [], "codes": []}

    def native(operation, fields, expected):
        if operation == "read_workspace":
            state.setdefault("reads", []).append(dict(fields))
            return state["read"]
        assert operation == "prepare_workspace_contained"
        state["prepares"] = state.get("prepares", 0) + 1
        state.setdefault("texts", []).append(fields["text"])
        if state.get("silent", 0) >= state["prepares"]:
            raise RestrictedPytestError(
                "pytest_restricted_sandbox_unavailable",
                "Native restricted execution preparation is unavailable (native_request_context_timeout); "
                "execution was not started.",
            )
        if state.get("refuse"):
            reasons = state.get("reasons", {})
            raise RestrictedPytestError("pytest_restricted_invalid_command", reasons.get(fields["text"], "not a list"))
        state["fields"] = dict(fields)
        box = {"box": state["box"]} if "box" in state else {}
        return {"root": str(tmp_path), "steps": state["steps"], **box}

    def backend(argv, *, env, timeout_seconds, cwd, merge_stderr=False, **_):
        launches.append(
            {"argv": list(argv), "cwd": cwd, "merge": merge_stderr, "timeout": timeout_seconds, "env": dict(env)}
        )
        return state["codes"][len(launches) - 1]

    stub_receipt_routes(monkeypatch)
    monkeypatch.setattr(windows, "restricted_native", native)
    monkeypatch.setattr(windows_prepare, "restricted_native", native)
    monkeypatch.setattr(windows, "_run_backend_process", backend)
    monkeypatch.setattr(windows, "settled_authority", lambda authorize, payload: RECEIPT)

    def call(command="cmd"):
        return windows.run_windows_chain(
            {"tool_input": {"command": command}},
            workspace=tmp_path,
            authorize=lambda payload: RECEIPT,
            first_receipt=RECEIPT,
            home_dir=tmp_path,
            timeout_seconds=60,
        )

    return state, launches, call, tmp_path


def test_a_build_then_return_runs_the_build_and_ends_clean(windows_sink, capsys):
    state, launches, call, root = windows_sink
    state["steps"] = [_enter(root, "dash", link="first"), _run(root, "dash", link="and"), _enter(root, "", link="and")]
    state["codes"] = [0]
    assert call() == 0
    assert len(launches) == 1
    argv = launches[0]["argv"]
    assert argv[1:5] == ["contained-readonly-windows", "--profile", WORKSPACE_PROFILE, "--workspace"]
    assert argv[argv.index("--cwd") + 1] == str(root / "dash")
    assert argv[argv.index("--") + 1 :] == ["C:/node/node.exe", "node_modules/tool.js"]
    assert launches[0]["timeout"] == 60 + windows._STAGING_GRACE_SECONDS


def test_and_skips_after_a_failure_and_then_always_runs(windows_sink):
    state, launches, call, root = windows_sink
    state["steps"] = [
        _run(root, "", link="first"),
        _run(root, "", link="and"),
        _run(root, "", link="then"),
    ]
    state["codes"] = [3, 0]
    assert call() == 0
    assert len(launches) == 2


def test_a_failed_last_step_is_the_commands_status(windows_sink):
    state, _, call, root = windows_sink
    state["steps"] = [_run(root, "", link="first"), _run(root, "", link="then")]
    state["codes"] = [0, 7]
    assert call() == 7


def test_a_return_with_dash_prints_where_it_went(windows_sink, capsys):
    state, _, call, root = windows_sink
    state["steps"] = [_run(root, "", link="first"), _enter(root, "", announce=True)]
    state["codes"] = [0]
    assert call() == 0
    assert capsys.readouterr().out.strip() == root.as_posix()


def test_a_tail_filter_keeps_only_the_last_lines_and_its_status(windows_sink, capsys, monkeypatch):
    state, _, call, root = windows_sink

    def backend(argv, *, env, timeout_seconds, cwd, merge_stderr=False, **_):
        import sys

        sys.stdout.write("".join(f"line {number}\n" for number in range(10)))
        return 1

    monkeypatch.setattr(windows, "_run_backend_process", backend)
    filtered = {
        "kind": "tail",
        "count": 2,
        "merge_stderr": True,
        "status_label": None,
        "status_from_core": False,
        "success_label": None,
        "failure_label": None,
        "stages": [],
        "file": None,
    }
    state["steps"] = [_run(root, "", link="first", output=filtered)]
    # A bounded filter's own status is the shell's: `tail` succeeded.
    assert call() == 0
    assert capsys.readouterr().out == "line 8\nline 9\n"


def test_a_quiet_stderr_is_discarded(windows_sink, capsys, monkeypatch):
    state, _, call, root = windows_sink

    def backend(argv, *, env, timeout_seconds, cwd, merge_stderr=False, **_):
        import sys

        sys.stderr.write("noise\n")
        sys.stdout.write("kept\n")
        return 0

    monkeypatch.setattr(windows, "_run_backend_process", backend)
    state["steps"] = [_run(root, "", link="first", stderr="discard")]
    assert call() == 0
    captured = capsys.readouterr()
    assert captured.out == "kept\n"
    assert captured.err == ""


def test_a_bare_merge_asks_the_runner_for_one_stream(windows_sink):
    state, launches, call, root = windows_sink
    state["steps"] = [_run(root, "", link="first", stderr="merge")]
    state["codes"] = [0]
    assert call() == 0
    assert launches[0]["merge"] is True


def test_a_list_native_authority_does_not_read_is_left_to_the_other_routes(windows_sink):
    state, launches, call, _ = windows_sink
    state["refuse"] = True
    assert call() is None
    assert launches == []


def _run_from_a_workspace_receipt(root, **options):
    return windows.run_workspace_contained(
        {"tool_input": {"command": "cmd"}},
        workspace=root,
        authorize=lambda payload: RECEIPT,
        first_receipt=RECEIPT,
        **{"cwd": root, "home_dir": root, "timeout_seconds": 60, **options},
    )


def test_a_receipt_that_comes_late_still_runs_the_windows_steps(windows_sink, monkeypatch):
    state, launches, _, root = windows_sink
    monkeypatch.setattr(windows, "_run_posix_workspace", lambda *_, **__: pytest.fail("used the POSIX plan"))
    state["steps"] = [_run(root, "")]
    state["codes"] = [0]
    assert _run_from_a_workspace_receipt(root) == 0
    assert len(launches) == 1


@pytest.mark.parametrize("why", ["refused", "merged", "elsewhere"])
def test_a_command_the_windows_runner_does_not_take_is_not_started(windows_sink, monkeypatch, why):
    state, launches, _, root = windows_sink
    monkeypatch.setattr(windows, "_run_posix_workspace", lambda *_, **__: pytest.fail("used the POSIX plan"))
    state["steps"] = [_run(root, "")]
    state["codes"] = [0]
    state["refuse"] = why == "refused"
    (root / "inner").mkdir()
    options = {"merged": {"merge_stderr": True}, "elsewhere": {"cwd": root / "inner"}}.get(why, {})
    with pytest.raises(RestrictedPytestError, match="for the Windows sandbox, so it was not started"):
        _run_from_a_workspace_receipt(root, **options)
    assert launches == []


def test_a_plan_for_another_profile_or_backend_never_launches(windows_sink):
    state, launches, call, root = windows_sink
    plan = _plan(root, "")
    state["steps"] = [
        {
            "link": "first",
            "kind": "run",
            "plan": {**plan, "profile_version": "node-build-output-v1"},
            "stderr": "keep",
            "output": None,
        }
    ]
    with pytest.raises(RestrictedPytestError):
        call()
    state["steps"] = [
        {
            "link": "first",
            "kind": "run",
            "plan": {**plan, "backend": "macos-seatbelt"},
            "stderr": "keep",
            "output": None,
        }
    ]
    with pytest.raises(RestrictedPytestError):
        call()
    assert launches == []


def test_a_fail_step_prints_the_programs_error_and_keeps_its_status(windows_sink, capsys):
    state, launches, call, root = windows_sink
    state["steps"] = [
        {"link": "first", "kind": "fail", "text": "npm found no package.json\n", "status": 254},
        {**_run(root, ""), "link": "then"},
    ]
    state["codes"] = [3]
    assert call() == 3
    assert "npm found no package.json" in capsys.readouterr().err
    assert len(launches) == 1
    state["steps"] = [{"link": "first", "kind": "fail", "text": "x", "status": 254}, _run(root, "", link="and")]
    launches.clear()
    assert call() == 254
    assert launches == []


@pytest.mark.parametrize("status", [0, 256, -1, True, "254", None])
def test_a_fail_step_with_an_out_of_range_status_is_refused(windows_sink, status):
    state, launches, call, _root = windows_sink
    state["steps"] = [{"link": "first", "kind": "fail", "text": "x", "status": status}]
    with pytest.raises(RestrictedPytestError):
        call()
    assert launches == []


def test_a_pytest_run_step_launches_in_the_read_only_pytest_profile(windows_sink):
    state, launches, call, root = windows_sink
    plan = {**_plan(root, ""), "profile_version": PYTEST_READ_ONLY_PROFILE_VERSION}
    state["steps"] = [{"link": "first", "kind": "run", "plan": plan, "stderr": "keep", "output": None}]
    state["codes"] = [0]
    assert call() == 0
    argv = launches[0]["argv"]
    assert argv[1:4] == ["contained-readonly-windows", "--profile", PYTEST_READ_ONLY_PROFILE_VERSION]
    assert "--python-path" not in argv
    # A workspace folder the chain read in front of the launcher goes to the
    # runner as its own option; anything that is not text is refused.
    launches.clear()
    state["steps"] = [
        {"link": "first", "kind": "run", "plan": {**plan, "python_path": "src"}, "stderr": "keep", "output": None}
    ]
    state["codes"] = [0]
    assert call() == 0
    argv = launches[0]["argv"]
    assert argv[argv.index("--python-path") + 1] == "src"
    assert argv.index("--python-path") < argv.index("--")
    launches.clear()
    state["steps"] = [
        {"link": "first", "kind": "run", "plan": {**plan, "python_path": ["src"]}, "stderr": "keep", "output": None}
    ]
    with pytest.raises(RestrictedPytestError):
        call()
    assert launches == []


def test_a_script_that_only_reads_launches_in_the_read_only_python_profile(windows_sink):
    state, launches, call, root = windows_sink
    plan = {**_plan(root, ""), "profile_version": PYTHON_EVAL_READ_ONLY_PROFILE_VERSION}
    state["steps"] = [{"link": "first", "kind": "run", "plan": plan, "stderr": "keep", "output": None}]
    state["codes"] = [0]
    assert call() == 0
    argv = launches[0]["argv"]
    assert argv[1:4] == ["contained-readonly-windows", "--profile", PYTHON_EVAL_READ_ONLY_PROFILE_VERSION]
    assert "--python-path" not in argv
    assert "--setting" not in argv


def test_a_changed_receipt_after_planning_stops_the_run(windows_sink, monkeypatch):
    state, launches, call, root = windows_sink
    state["steps"] = [_run(root, "", link="first")]
    monkeypatch.setattr(
        windows, "settled_authority", lambda authorize, payload: {**RECEIPT, "command_binding_digest": "other"}
    )
    with pytest.raises(RestrictedPytestError):
        call()
    assert launches == []


def test_other_platforms_and_receipts_are_not_this_sinks(windows_sink, monkeypatch):
    state, launches, call, root = windows_sink
    state["steps"] = [_run(root, "", link="first")]
    state["codes"] = [0]
    assert (
        windows.run_windows_chain(
            {"tool_input": {"command": "cmd"}},
            workspace=root,
            authorize=lambda payload: RECEIPT,
            first_receipt={**RECEIPT, "reason_code": "native_other"},
            home_dir=root,
            timeout_seconds=60,
        )
        is None
    )
    monkeypatch.setattr(windows, "platform", "linux")
    assert call() is None
    assert launches == []


def _host(root: Path, name: str, *words: str, link: str = "and") -> dict[str, object]:
    directory = (root / name).as_posix()
    return {
        "link": link,
        "kind": "host",
        "cwd": str(root / name),
        "arguments": list(words),
        "text": f"cd '{directory}' && git {' '.join(words)}",
    }


def test_a_git_step_runs_outside_the_sandbox_after_guard_proves_it_again(windows_sink, monkeypatch):
    state, launches, call, root = windows_sink
    ran: list[dict[str, object]] = []
    judged: list[str] = []

    def git(arguments, *, cwd, workspace, timeout_seconds, excluded=(), program="git", stderr="keep", capture=False):
        ran.append({"arguments": arguments, "cwd": cwd, "excluded": excluded, "program": program, "stderr": stderr})
        return 0

    def settled(authorize, payload):
        judged.append(payload["tool_input"]["command"])
        return {**RECEIPT, "decision": "allow", "policy_action": "allow"} if len(judged) > 1 else RECEIPT

    monkeypatch.setattr(windows, "run_git_on_host", git)
    monkeypatch.setattr(windows, "settled_authority", settled)
    state["steps"] = [
        _enter(root, "", link="first"),
        _host(root, "", "status", "--short"),
        _run(root, "", link="and"),
    ]
    state["codes"] = [0]
    assert call() == 0
    assert ran == [
        {"arguments": ["status", "--short"], "cwd": root, "excluded": (root,), "program": "git", "stderr": "keep"}
    ]
    assert judged[1] == f"cd '{root.as_posix()}' && git status --short"
    assert len(launches) == 1


@pytest.mark.parametrize("stderr", ["discard", "merge"])
def test_a_git_step_ending_in_a_quiet_or_merged_stderr_runs_with_it(windows_sink, monkeypatch, stderr):
    state, _, call, root = windows_sink
    ran: list[tuple[list[str], str]] = []
    judged: list[str] = []

    def git(arguments, *, cwd, workspace, timeout_seconds, excluded=(), program="git", stderr="keep", capture=False):
        ran.append((arguments, stderr))
        return 0

    def settled(authorize, payload):
        judged.append(payload["tool_input"]["command"])
        return {**RECEIPT, "decision": "allow", "policy_action": "allow"} if len(judged) > 1 else RECEIPT

    monkeypatch.setattr(windows, "run_git_on_host", git)
    monkeypatch.setattr(windows, "settled_authority", settled)
    state["steps"] = [
        {**_host(root, "", "add", "-A", link="first"), "stderr": stderr},
        _host(root, "", "log", "-1", "--oneline", link="then"),
    ]
    assert call() == 0
    assert ran == [(["add", "-A"], stderr), (["log", "-1", "--oneline"], "keep")]
    # Guard judges each step without the redirect, which opens no file.
    assert judged[1:] == [f"cd '{root.as_posix()}' && git add -A", f"cd '{root.as_posix()}' && git log -1 --oneline"]


def test_a_git_step_piped_into_a_filter_prints_only_what_the_filter_keeps(windows_sink, monkeypatch, capsys):
    state, _, call, root = windows_sink
    ran: list[bool] = []

    def git(arguments, *, cwd, workspace, timeout_seconds, excluded=(), program="git", stderr="keep", capture=False):
        ran.append(capture)
        sys.stdout.write("one\ntwo\nthree\nfour\n")
        return 0

    judged: list[str] = []

    def settled(authorize, payload):
        judged.append(payload["tool_input"]["command"])
        return {**RECEIPT, "decision": "allow", "policy_action": "allow"} if len(judged) > 1 else RECEIPT

    monkeypatch.setattr(windows, "run_git_on_host", git)
    monkeypatch.setattr(windows, "settled_authority", settled)
    state["steps"] = [
        {
            **_host(root, "", "status", "--short", link="first"),
            "output": {"kind": "tail", "count": 2, "merge_stderr": False},
        }
    ]
    assert call() == 0
    assert ran == [True]
    out = capsys.readouterr().out
    assert "three\nfour\n" in out
    assert "one\n" not in out


def test_a_git_step_whose_filter_merges_stderr_it_kept_is_refused(windows_sink, monkeypatch):
    state, _, call, root = windows_sink
    ran: list[object] = []
    judged: list[str] = []

    def settled(authorize, payload):
        judged.append(payload["tool_input"]["command"])
        return {**RECEIPT, "decision": "allow", "policy_action": "allow"} if len(judged) > 1 else RECEIPT

    monkeypatch.setattr(windows, "run_git_on_host", lambda *args, **kwargs: ran.append(args) or 0)
    monkeypatch.setattr(windows, "settled_authority", settled)
    state["steps"] = [
        {
            **_host(root, "", "status", link="first"),
            "output": {"kind": "head", "count": 3, "merge_stderr": True},
        }
    ]
    with pytest.raises(Exception, match="Invalid workspace sandbox plan"):
        call()
    assert ran == []


def test_a_git_step_with_an_unknown_stderr_is_refused(windows_sink, monkeypatch):
    state, _, call, root = windows_sink
    ran: list[object] = []
    monkeypatch.setattr(windows, "run_git_on_host", lambda *args, **kwargs: ran.append(args) or 0)
    state["steps"] = [{**_host(root, "", "add", "-A", link="first"), "stderr": "err.txt"}]
    with pytest.raises(Exception, match="Invalid workspace sandbox plan"):
        call()
    assert ran == []


def test_a_reader_step_runs_its_quoted_words_after_guard_proves_the_text(windows_sink, monkeypatch):
    state, _, call, root = windows_sink
    ran: list[dict[str, object]] = []
    judged: list[str] = []

    def host(arguments, *, cwd, workspace, timeout_seconds, excluded=(), program="git", stderr="keep", capture=False):
        ran.append({"program": program, "arguments": arguments})
        return 0

    def settled(authorize, payload):
        judged.append(payload["tool_input"]["command"])
        return {**RECEIPT, "decision": "allow", "policy_action": "allow"} if len(judged) > 1 else RECEIPT

    monkeypatch.setattr(windows, "run_git_on_host", host)
    monkeypatch.setattr(windows, "settled_authority", settled)
    text = f"cd '{root.as_posix()}' && rg -n 'title|name' README.md"
    state["steps"] = [
        _run(root, "", link="first"),
        {
            "link": "then",
            "kind": "host",
            "program": "rg",
            "cwd": str(root),
            "arguments": ["-n", "title|name", "README.md"],
            "text": text,
        },
    ]
    state["codes"] = [0]
    assert call() == 0
    assert ran == [{"program": "rg", "arguments": ["-n", "title|name", "README.md"]}]
    assert judged[1] == text


@pytest.mark.parametrize(
    ("program", "text_tail"),
    [
        # A program the planner never hands over.
        ("curl", "curl -n x"),
        # Words that differ from the text Guard judges.
        ("rg", "rg -n title README.md"),
    ],
)
def test_a_reader_step_that_does_not_match_its_text_is_refused(windows_sink, monkeypatch, program, text_tail):
    state, _, call, root = windows_sink
    ran: list[object] = []
    monkeypatch.setattr(windows, "run_git_on_host", lambda *args, **kwargs: ran.append(args) or 0)
    state["steps"] = [
        {
            "link": "first",
            "kind": "host",
            "program": program,
            "cwd": str(root),
            "arguments": ["-n", "title|name", "README.md"] if program == "rg" else ["-n", "x"],
            "text": f"cd '{root.as_posix()}' && {text_tail}",
        }
    ]
    with pytest.raises(RestrictedPytestError):
        call()
    assert ran == []


@pytest.mark.parametrize(
    ("answer", "runs"),
    [
        ({"decision": "allow", "policy_action": "allow"}, True),
        ({"decision": "allow", "policy_action": "warn", "reason_code": "native_policy_warning"}, True),
        (CLAUDE_ALLOW, True),
        ({**CLAUDE_ALLOW, "reason_code": "native_command_review_required"}, False),
        ({**CLAUDE_ALLOW, "hookSpecificOutput": {"permissionDecision": "ask"}}, False),
        ({"decision": "allow", "policy_action": "review"}, False),
        ({"decision": "allow", "policy_action": "sandbox-required"}, False),
        ({"decision": "allow", "policy_action": "warn", "observe_mode": True}, False),
        ({"decision": "review", "policy_action": "warn"}, False),
    ],
)
def test_a_git_step_runs_only_when_guard_lets_it_run_on_its_own(windows_sink, monkeypatch, answer, runs):
    state, _, call, root = windows_sink
    ran: list[object] = []
    judged: list[str] = []

    def settled(authorize, payload):
        judged.append(payload["tool_input"]["command"])
        return answer if len(judged) > 1 else RECEIPT

    monkeypatch.setattr(windows, "run_git_on_host", lambda *args, **kwargs: ran.append(args) or 0)
    monkeypatch.setattr(windows, "settled_authority", settled)
    state["steps"] = [
        _enter(root, "", link="first"),
        _host(root, "", "remote", "-v"),
        _run(root, "", link="and"),
    ]
    state["codes"] = [0]
    if runs:
        assert call() == 0
        assert len(ran) == 1
    else:
        with pytest.raises(RestrictedPytestError):
            call()
        assert ran == []


def test_a_git_step_guard_does_not_prove_never_runs(windows_sink, monkeypatch):
    state, launches, call, root = windows_sink
    ran: list[object] = []
    monkeypatch.setattr(windows, "run_git_on_host", lambda *args, **kwargs: ran.append(args) or 0)
    state["steps"] = [_host(root, "", "push", link="first"), _run(root, "", link="and")]
    with pytest.raises(RestrictedPytestError):
        call()
    assert ran == []
    assert launches == []


def test_a_git_step_outside_the_root_is_refused(windows_sink, monkeypatch):
    state, _, call, root = windows_sink
    ran: list[object] = []
    monkeypatch.setattr(windows, "run_git_on_host", lambda *args, **kwargs: ran.append(args) or 0)
    judged: list[str] = []

    def settled(authorize, payload):
        judged.append(payload["tool_input"]["command"])
        return {**RECEIPT, "decision": "allow", "policy_action": "allow"} if len(judged) > 1 else RECEIPT

    monkeypatch.setattr(windows, "settled_authority", settled)
    step = _host(root, "", "status", link="first")
    step["cwd"] = str(root.parent)
    state["steps"] = [step]
    with pytest.raises(RestrictedPytestError):
        call()
    assert ran == []


def test_git_is_found_only_directly_inside_an_absolute_search_entry(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.runtime import host_steps

    real = tmp_path / "real"
    real.mkdir()
    name = "git.exe" if host_steps.os.name == "nt" else "git"
    (real / name).write_text("", encoding="utf-8")
    (real / name).chmod(0o755)

    entries = host_steps.os.pathsep.join(["", "relative", str(tmp_path / "missing"), str(real)])

    found = host_steps._git_outside(entries)
    assert found is not None
    assert Path(found) == real / name
    assert host_steps._git_outside(host_steps.os.pathsep.join(["", "relative"])) is None


def test_a_planted_git_in_the_current_directory_does_not_hide_the_installed_one(tmp_path: Path, monkeypatch) -> None:
    from codex_plugin_scanner.guard.runtime import host_steps

    decoy = tmp_path / "decoy"
    real = tmp_path / "real"
    decoy.mkdir()
    real.mkdir()
    name = "git.exe" if host_steps.os.name == "nt" else "git"
    for directory in (decoy, real):
        (directory / name).write_text("", encoding="utf-8")
        (directory / name).chmod(0o755)
    monkeypatch.chdir(decoy)

    found = host_steps._git_outside(str(real))

    assert found is not None
    assert Path(found) == real / name


def test_echo_and_ls_steps_are_answered_by_the_sink(windows_sink, capsys):
    state, launches, call, root = windows_sink
    (root / "src").mkdir()
    for name in ("b.ts", "a.ts", ".hidden"):
        (root / "src" / name).write_text("x")
    state["steps"] = [
        _run(root, "", link="first"),
        {"link": "and", "kind": "list", "directory": str(root / "src")},
        {"link": "and", "kind": "print", "text": "done\n"},
    ]
    state["codes"] = [0]
    assert call() == 0
    assert len(launches) == 1
    assert capsys.readouterr().out == "a.ts\nb.ts\ndone\n"


def test_a_list_step_outside_the_root_is_refused(windows_sink, tmp_path_factory):
    state, _, call, _root = windows_sink
    outside = tmp_path_factory.mktemp("outside")
    state["steps"] = [{"link": "first", "kind": "list", "directory": str(outside)}]
    with pytest.raises(RestrictedPytestError):
        call()


def test_a_list_step_whose_directory_is_gone_fails_like_ls(windows_sink, capsys):
    state, launches, call, root = windows_sink
    state["steps"] = [
        _run(root, "", link="first"),
        {"link": "then", "kind": "list", "directory": str(root / "src")},
        {"link": "then", "kind": "print", "text": "done\n"},
    ]
    state["codes"] = [0]
    assert call() == 0
    assert len(launches) == 1
    captured = capsys.readouterr()
    assert captured.out == "done\n"
    assert "ls: cannot access" in captured.err
    state["steps"] = [
        _run(root, "", link="first"),
        {"link": "then", "kind": "list", "directory": str(root / "src")},
    ]
    state["codes"] = [0, 0]
    assert call() == 2


def test_a_python_run_gets_its_settings_and_its_own_timeout(windows_sink):
    state, launches, call, root = windows_sink
    step = _run(root, "")
    step["plan"] = {
        **step["plan"],
        "command": ["C:/Python/python.exe", "-c", "print(1)"],
        "environment": {"TZ": "UTC", "PYTHONUNBUFFERED": "1"},
        "timeout_seconds": 30,
        "python_path": "src",
    }
    state["steps"] = [step]
    state["codes"] = [0]
    assert call() == 0
    (launch,) = launches
    argv = launch["argv"]
    # Each setting is an option of the run, not part of the launcher's own
    # environment, which the run does not inherit.
    given = [argv[at + 1] for at, word in enumerate(argv[: argv.index("--")]) if word == "--setting"]
    assert given == ["TZ=UTC", "PYTHONUNBUFFERED=1"]
    assert argv[argv.index("--timeout-seconds") + 1] == "30"
    # The import path goes to the runner as its own option, before the command.
    assert argv[argv.index("--python-path") + 1] == "src"
    assert argv.index("--python-path") < argv.index("--")


def test_a_run_with_malformed_settings_is_refused(windows_sink):
    state, launches, call, root = windows_sink
    step = _run(root, "")
    step["plan"] = {**step["plan"], "environment": {"TZ": 1}}
    state["steps"] = [step]
    state["codes"] = [0]
    with pytest.raises(RestrictedPytestError):
        call()
    assert launches == []


def test_a_run_with_a_malformed_import_path_is_refused(windows_sink):
    state, launches, call, root = windows_sink
    step = _run(root, "")
    step["plan"] = {**step["plan"], "python_path": ["src"]}
    state["steps"] = [step]
    state["codes"] = [0]
    with pytest.raises(RestrictedPytestError):
        call()
    assert launches == []


def _read(root: Path, *, link: str = "first", stderr: str = "keep") -> dict[str, object]:
    return {
        "link": link,
        "kind": "read",
        "stages": [["grep", "-rn", "marker", "src"]],
        "cwd": str(root),
        "stderr": stderr,
        "output": None,
    }


def test_a_read_step_prints_what_guard_read_and_starts_no_program(windows_sink, capsys):
    state, launches, call, root = windows_sink
    state["steps"] = [_read(root), {"link": "and", "kind": "print", "text": "done\n"}]
    state["read"] = {"stdout": "src/a.ts:1:marker\n", "stderr": "grep: x: binary file matches\n", "status": 0}
    assert call() == 0
    assert launches == []
    assert state["reads"] == [
        {"stages": [["grep", "-rn", "marker", "src"]], "cwd": root.resolve(), "root": root.resolve()}
    ]
    captured = capsys.readouterr()
    assert captured.out == "src/a.ts:1:marker\ndone\n"
    assert captured.err == "grep: x: binary file matches\n"


def test_a_read_step_keeps_the_tools_status_and_its_stderr_choice(windows_sink, capsys):
    state, _, call, root = windows_sink
    state["steps"] = [_read(root, stderr="discard"), {"link": "and", "kind": "print", "text": "done\n"}]
    state["read"] = {"stdout": "", "stderr": "grep: missing: No such file or directory\n", "status": 2}
    assert call() == 2
    assert capsys.readouterr() == ("", "")


def test_a_read_step_outside_the_root_or_with_a_bad_answer_is_refused(windows_sink, tmp_path_factory):
    state, _, call, root = windows_sink
    outside = tmp_path_factory.mktemp("outside")
    state["steps"] = [{**_read(root), "cwd": str(outside)}]
    state["read"] = {"stdout": "", "stderr": "", "status": 0}
    with pytest.raises(RestrictedPytestError):
        call()
    assert "reads" not in state
    state["steps"] = [_read(root)]
    state["read"] = {"stdout": b"raw", "stderr": "", "status": 0}
    with pytest.raises(RestrictedPytestError):
        call()


def _remove(paths: list[Path], *, recursive: bool = False, force: bool = False, link: str = "first"):
    return {
        "link": link,
        "kind": "remove",
        "paths": [str(path) for path in paths],
        "recursive": recursive,
        "force": force,
    }


def test_a_remove_step_deletes_a_file_and_an_output_folder(windows_sink, capsys):
    state, launches, call, root = windows_sink
    (root / "notes.md").write_text("x")
    (root / "dist" / "assets").mkdir(parents=True)
    (root / "dist" / "assets" / "app.js").write_text("x")
    state["steps"] = [
        _remove([root / "notes.md"]),
        _remove([root / "dist"], recursive=True, force=True, link="and"),
        {"link": "and", "kind": "print", "text": "removed\n"},
    ]
    assert call() == 0
    assert not launches
    assert not (root / "notes.md").exists()
    assert not (root / "dist").exists()
    assert capsys.readouterr().out == "removed\n"


def test_a_remove_step_takes_read_only_files_like_rm(windows_sink):
    state, _, call, root = windows_sink
    (root / "notes.md").write_text("x")
    (root / "dist" / "assets").mkdir(parents=True)
    (root / "dist" / "assets" / "app.js").write_text("x")
    for path in (root / "notes.md", root / "dist" / "assets" / "app.js"):
        path.chmod(stat.S_IREAD)
    state["steps"] = [
        _remove([root / "notes.md"]),
        _remove([root / "dist"], recursive=True, force=True, link="and"),
    ]
    assert call() == 0
    assert not (root / "notes.md").exists()
    assert not (root / "dist").exists()


def test_a_tree_removal_retries_only_file_and_folder_removals(tmp_path):
    target = tmp_path / "app.js"
    target.write_text("x")
    target.chmod(stat.S_IREAD)
    windows._retry_read_only(os.unlink, str(target), None)
    assert not target.exists()
    with pytest.raises(OSError):
        windows._retry_read_only(os.scandir, str(tmp_path), None)


def test_a_read_only_file_with_another_hard_link_keeps_its_attribute(tmp_path):
    outside = tmp_path / "store" / "app.js"
    outside.parent.mkdir()
    outside.write_text("x")
    outside.chmod(stat.S_IREAD)
    linked = tmp_path / "work" / "app.js"
    linked.parent.mkdir()
    os.link(outside, linked)
    with pytest.raises(PermissionError):
        windows._retry_read_only(os.unlink, str(linked), None)
    assert not os.stat(outside).st_mode & stat.S_IWRITE
    assert linked.exists()


def test_a_remove_step_fails_like_rm_for_a_missing_file_or_a_folder(windows_sink, capsys):
    state, _, call, root = windows_sink
    (root / "src").mkdir()
    state["steps"] = [_remove([root / "gone.md"])]
    assert call() == 1
    assert "No such file or directory" in capsys.readouterr().err
    state["steps"] = [_remove([root / "gone.md"], force=True)]
    assert call() == 0
    state["steps"] = [_remove([root / "src"])]
    assert call() == 1
    assert "Is a directory" in capsys.readouterr().err
    assert (root / "src").is_dir()


def test_a_remove_step_outside_the_root_or_in_git_is_refused(windows_sink, tmp_path_factory):
    state, _, call, root = windows_sink
    outside = tmp_path_factory.mktemp("outside")
    (outside / "keep.md").write_text("x")
    (root / ".git").mkdir()
    (root / ".git" / "config").write_text("x")
    (root / "src").mkdir()
    (root / "src" / "away").symlink_to(outside, target_is_directory=True)
    for step in (
        _remove([outside / "keep.md"]),
        _remove([root / ".git" / "config"]),
        _remove([root], recursive=True),
        _remove([root / "src" / "away"], recursive=True),
        _remove([root / "src" / "away" / "keep.md"]),
    ):
        state["steps"] = [step]
        with pytest.raises(RestrictedPytestError):
            call()
    assert (outside / "keep.md").exists()
    assert (root / ".git" / "config").exists()


def test_a_remove_step_never_takes_a_nested_repository_or_a_trailing_dot_git(windows_sink, tmp_path_factory):
    state, _, call, root = windows_sink
    outside = tmp_path_factory.mktemp("outside")
    (outside / "keep.md").write_text("x")
    (root / "dist" / "repo" / ".git").mkdir(parents=True)
    (root / "dist" / "repo" / ".git" / "HEAD").write_text("x")
    (root / "out" / "inner").mkdir(parents=True)
    (root / "out" / "inner" / "away").symlink_to(outside, target_is_directory=True)
    (root / ".git").mkdir()
    for step in (
        _remove([root / "dist"], recursive=True, force=True),
        _remove([root / "out"], recursive=True, force=True),
        _remove([root / ".git."], recursive=True, force=True),
        _remove([root / ".GIT "], recursive=True, force=True),
    ):
        state["steps"] = [step]
        with pytest.raises(RestrictedPytestError):
            call()
    assert (root / "dist" / "repo" / ".git" / "HEAD").exists()
    assert (outside / "keep.md").exists()
    assert (root / ".git").is_dir()


def _speaking(monkeypatch, *, launched: list[str] | None = None):
    def backend(argv, *, env, timeout_seconds, cwd, merge_stderr=False, stdout_capture=None, **_):
        import sys

        if launched is not None:
            launched.append("run")
        out = b"out\nerr\n" if merge_stderr else b"out\n"
        if stdout_capture is None:
            sys.stdout.write(out.decode())
        else:
            stdout_capture.extend(out)
        if not merge_stderr:
            sys.stderr.write("err\n")
        return 0

    monkeypatch.setattr(windows, "_run_backend_process", backend)


def test_a_redirected_run_writes_its_output_to_the_file_and_not_the_screen(windows_sink, capsys, monkeypatch):
    state, _, call, root = windows_sink
    _speaking(monkeypatch)
    state["steps"] = [_run(root, "", redirect=root / "calc.log")]
    assert call() == 0
    assert (root / "calc.log").read_text() == "out\n"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "err\n"


def test_a_redirect_with_a_merge_takes_both_streams_and_a_quiet_one_drops_stderr(windows_sink, capsys, monkeypatch):
    state, _, call, root = windows_sink
    _speaking(monkeypatch)
    state["steps"] = [_run(root, "", stderr="merge", redirect=root / "calc.log")]
    assert call() == 0
    assert (root / "calc.log").read_text() == "out\nerr\n"
    assert capsys.readouterr().err == ""
    state["steps"] = [_run(root, "", stderr="discard", redirect=root / "calc.log")]
    assert call() == 0
    assert (root / "calc.log").read_text() == "out\n"
    assert capsys.readouterr().err == ""


def _native_answer(monkeypatch, output: bytes, *, truncated: bool = False):
    """The real capture path, with the native supervisor's answer stood in."""
    from codex_plugin_scanner.guard.runtime import restricted_pytest_sandbox

    shown = output.decode("utf-8", "replace").replace("\r\n", "\n") + ("\n[cut]\n" if truncated else "")
    streams = {
        "stdout": {"bytes": output, "text": shown, "truncated": truncated},
        "stderr": {"bytes": b"", "text": "", "truncated": False},
    }
    answer = {"exit_code": 0, "timed_out": False, "write_denied": False, **streams}
    monkeypatch.setattr(restricted_pytest_sandbox, "run_restricted_backend", lambda fields: answer)
    monkeypatch.setattr(windows, "_run_backend_process", restricted_pytest_sandbox._run_backend_process)


def test_a_redirect_saves_the_programs_own_bytes(windows_sink, capsys, monkeypatch):
    state, _, call, root = windows_sink
    output = b"one\r\ntwo\x00\xff\x1b[31m\r\n"
    _native_answer(monkeypatch, output)
    state["steps"] = [_run(root, "", redirect=root / "calc.log")]
    assert call() == 0
    assert (root / "calc.log").read_bytes() == output
    assert capsys.readouterr() == ("", "")


def test_a_save_of_output_too_long_to_keep_is_not_a_success(windows_sink, capsys, monkeypatch):
    state, _, call, root = windows_sink
    _native_answer(monkeypatch, b"start", truncated=True)
    state["steps"] = [
        _run(root, "", redirect=root / "calc.log"),
        {"link": "and", "kind": "print", "text": "saved\n"},
    ]
    assert call() == 1
    assert (root / "calc.log").read_bytes() == b"start"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "calc.log" in captured.err


def test_a_save_that_fails_after_the_run_is_the_steps_failure(windows_sink, capsys, monkeypatch):
    state, _, call, root = windows_sink
    _speaking(monkeypatch)
    write = Path.write_bytes

    def full(self, data):
        if data:
            raise OSError(28, "No space left on device")
        return write(self, data)

    monkeypatch.setattr(Path, "write_bytes", full)
    state["steps"] = [
        _run(root, "", redirect=root / "calc.log"),
        {"link": "and", "kind": "print", "text": "saved\n"},
    ]
    assert call() == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "calc.log" in captured.err


def test_a_folder_put_where_the_save_goes_is_the_steps_failure(windows_sink, capsys, monkeypatch):
    state, _, call, root = windows_sink

    def backend(argv, *, env, timeout_seconds, cwd, stdout_capture, **_):
        (root / "calc.log").unlink(missing_ok=True)
        (root / "calc.log").mkdir()
        return 0

    monkeypatch.setattr(windows, "_run_backend_process", backend)
    state["steps"] = [
        _run(root, "", redirect=root / "calc.log"),
        {"link": "and", "kind": "print", "text": "saved\n"},
    ]
    assert call() == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "calc.log" in captured.err
    assert list((root / "calc.log").iterdir()) == []


def test_a_folder_an_earlier_run_took_away_ends_the_list(windows_sink, capsys, monkeypatch):
    state, _, call, root = windows_sink
    launched: list[str] = []

    def backend(argv, *, env, timeout_seconds, cwd, merge_stderr=False, **_):
        launched.append("run")
        (root / "dist").rmdir()
        return 0

    monkeypatch.setattr(windows, "_run_backend_process", backend)
    for link in ("and", "then"):
        launched.clear()
        state["steps"] = [
            _run(root, ""),
            _enter(root, "dist", link=link),
            {"link": link, "kind": "print", "text": "done\n"},
            _run(root, "", link=link),
        ]
        assert call() == 1
        assert launched == ["run"]
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "cd: dist" in captured.err


def test_a_redirect_replaces_an_existing_file_even_when_the_run_fails(windows_sink, monkeypatch):
    state, _, call, root = windows_sink
    (root / "calc.log").write_text("old\n")

    def backend(argv, *, env, timeout_seconds, cwd, merge_stderr=False, **_):
        raise RestrictedPytestError("pytest_restricted_timeout", "late", exit_code=124)

    monkeypatch.setattr(windows, "_run_backend_process", backend)
    state["steps"] = [_run(root, "", redirect=root / "calc.log")]
    with pytest.raises(RestrictedPytestError):
        call()
    assert (root / "calc.log").read_text() == ""


def test_a_redirect_outside_the_root_or_in_git_never_starts_the_run(windows_sink, tmp_path_factory, monkeypatch):
    state, _, call, root = windows_sink
    outside = tmp_path_factory.mktemp("outside")
    (outside / "keep.log").write_text("keep")
    (root / ".git").mkdir()
    (root / "src").mkdir()
    (root / "src" / "away").symlink_to(outside, target_is_directory=True)
    (root / "src" / "linked.log").symlink_to(outside / "keep.log")
    (root / "src" / "folder").mkdir()
    os.link(outside / "keep.log", root / "twin.log")
    launched: list[str] = []
    _speaking(monkeypatch, launched=launched)
    for target in (
        outside / "keep.log",
        outside / "new.log",
        root / ".git" / "config",
        root / ".git.",
        root / "src" / "away" / "new.log",
        root / "src" / "linked.log",
        root / "src" / "folder",
        root / "twin.log",
        root,
    ):
        state["steps"] = [_run(root, "", redirect=target)]
        with pytest.raises(RestrictedPytestError):
            call()
    assert launched == []
    assert (outside / "keep.log").read_text() == "keep"
    assert not (outside / "new.log").exists()
    assert not (root / ".git" / "config").exists()


@pytest.fixture
def profile_temp(monkeypatch, tmp_path_factory):
    folder = tmp_path_factory.mktemp("profile-temp")
    monkeypatch.setenv("TEMP", str(folder))
    monkeypatch.setenv("TMP", str(folder))
    return folder


def test_a_scratch_log_is_written_in_the_temporary_folder_beside_the_workspace(
    windows_sink, profile_temp, capsys, monkeypatch
):
    state, _, call, root = windows_sink
    _speaking(monkeypatch)
    state["steps"] = [_run(root, "", stderr="merge", redirect=profile_temp / "tsc.log", scratch_log=True)]
    assert call() == 0
    assert (profile_temp / "tsc.log").read_text() == "out\nerr\n"
    assert capsys.readouterr().err == ""
    assert not (root / "tsc.log").exists()
    # A regular file already there is replaced.
    (profile_temp / "old.log").write_text("old\n")
    state["steps"] = [_run(root, "", redirect=profile_temp / "old.log", scratch_log=True)]
    assert call() == 0
    assert (profile_temp / "old.log").read_text() == "out\n"


def test_a_scratch_log_anywhere_else_never_starts_the_run(windows_sink, profile_temp, tmp_path_factory, monkeypatch):
    state, _, call, root = windows_sink
    outside = tmp_path_factory.mktemp("outside")
    (outside / "keep.log").write_text("keep")
    (profile_temp / "sub").mkdir()
    (profile_temp / "folder.log").mkdir()
    (profile_temp / "real.log").write_text("real")
    (profile_temp / "linked.log").symlink_to(profile_temp / "real.log")
    (profile_temp / "away").symlink_to(outside, target_is_directory=True)
    os.link(outside / "keep.log", profile_temp / "twin.log")
    launched: list[str] = []
    _speaking(monkeypatch, launched=launched)
    for target in (
        outside / "keep.log",
        outside / "new.log",
        root / "calc.log",
        profile_temp / "sub" / "x.log",
        profile_temp / ".hidden.log",
        profile_temp / "folder.log",
        profile_temp / "linked.log",
        profile_temp / "away" / "new.log",
        profile_temp / "twin.log",
        profile_temp,
        Path("tsc.log"),
    ):
        state["steps"] = [_run(root, "", redirect=target, scratch_log=True)]
        with pytest.raises(RestrictedPytestError):
            call()
    assert launched == []
    assert (outside / "keep.log").read_text() == "keep"
    assert (profile_temp / "real.log").read_text() == "real"
    assert not (outside / "new.log").exists()


def test_a_scratch_log_needs_temp_and_tmp_to_name_its_folder(windows_sink, profile_temp, tmp_path_factory, monkeypatch):
    state, _, call, root = windows_sink
    elsewhere = tmp_path_factory.mktemp("elsewhere")
    launched: list[str] = []
    _speaking(monkeypatch, launched=launched)
    state["steps"] = [_run(root, "", redirect=profile_temp / "tsc.log", scratch_log=True)]
    for name, value in (("TMP", str(elsewhere)), ("TEMP", str(elsewhere)), ("TMP", None)):
        monkeypatch.setenv("TEMP", str(profile_temp))
        monkeypatch.setenv("TMP", str(profile_temp))
        if value is None:
            monkeypatch.delenv(name)
        else:
            monkeypatch.setenv(name, value)
        with pytest.raises(RestrictedPytestError):
            call()
    assert launched == []
    assert not (profile_temp / "tsc.log").exists()


def test_a_scratch_log_takes_two_spellings_of_the_same_temporary_folder(windows_sink, profile_temp, monkeypatch):
    state, _, call, root = windows_sink
    _speaking(monkeypatch)
    monkeypatch.setenv("TEMP", str(profile_temp))
    monkeypatch.setenv("TMP", str(profile_temp) + os.sep)
    state["steps"] = [_run(root, "", redirect=profile_temp / "tsc.log", scratch_log=True)]
    assert call() == 0
    assert (profile_temp / "tsc.log").exists()


def test_a_scratch_flag_without_a_file_or_not_a_bool_is_refused(windows_sink, profile_temp, monkeypatch):
    state, _, call, root = windows_sink
    launched: list[str] = []
    _speaking(monkeypatch, launched=launched)
    for step in (
        _run(root, "", scratch_log=True),
        _run(root, "", redirect=profile_temp / "tsc.log", scratch_log="yes"),
    ):
        state["steps"] = [step]
        with pytest.raises(RestrictedPytestError):
            call()
    assert launched == []


def test_a_redirect_beside_an_output_filter_is_refused(windows_sink, monkeypatch):
    state, _, call, root = windows_sink
    launched: list[str] = []
    _speaking(monkeypatch, launched=launched)
    filtered = {
        "kind": "tail",
        "count": 2,
        "merge_stderr": False,
        "status_label": None,
        "status_from_core": False,
        "success_label": None,
        "failure_label": None,
        "stages": [],
        "file": None,
    }
    state["steps"] = [_run(root, "", output=filtered, redirect=root / "calc.log")]
    with pytest.raises(RestrictedPytestError):
        call()
    assert launched == []
    assert not (root / "calc.log").exists()


def test_an_exit_ends_with_the_status_the_save_kept(windows_sink, capsys):
    state, launches, call, root = windows_sink
    state["steps"] = [
        _run(root, "", link="first"),
        {"link": "then", "kind": "save"},
        {"link": "then", "kind": "print", "text": "done\n"},
        {"link": "then", "kind": "exit"},
        _run(root, "", link="then"),
    ]
    state["codes"] = [5, 0]
    assert call() == 5
    # The exit ends the list: nothing after it starts.
    assert len(launches) == 1
    assert capsys.readouterr().out == "done\n"


def test_the_save_leaves_a_zero_status_for_the_step_after_it(windows_sink):
    state, launches, call, root = windows_sink
    state["steps"] = [
        _run(root, "", link="first"),
        {"link": "then", "kind": "save"},
        _run(root, "", link="and"),
        {"link": "then", "kind": "exit"},
    ]
    state["codes"] = [4, 0]
    assert call() == 4
    assert len(launches) == 2


def test_an_exit_with_no_status_saved_is_refused(windows_sink):
    state, _launches, call, root = windows_sink
    state["steps"] = [_run(root, "", link="first"), {"link": "then", "kind": "exit"}]
    state["codes"] = [0]
    with pytest.raises(RestrictedPytestError):
        call()


def _report(*, success=None, failure=None, **changes):
    return {
        "kind": "all",
        "count": 0,
        "merge_stderr": False,
        "status_label": None,
        "status_from_core": False,
        "success_label": success,
        "failure_label": failure,
        "stages": [],
        "file": None,
        **changes,
    }


@pytest.mark.parametrize(
    ("code", "arms", "printed", "status"),
    [
        (0, {"success": "CLEAN", "failure": "FAILED"}, "CLEAN\n", 0),
        (2, {"success": "CLEAN", "failure": "FAILED"}, "FAILED\n", 0),
        (0, {"success": "CLEAN"}, "CLEAN\n", 0),
        (2, {"success": "CLEAN"}, "", 2),
        (2, {"failure": "FAILED"}, "FAILED\n", 0),
        (0, {"failure": "FAILED"}, "", 0),
    ],
)
def test_a_trailing_report_prints_its_arm_after_the_scratch_log_is_written(
    windows_sink, profile_temp, capsys, monkeypatch, code, arms, printed, status
):
    state, _, call, root = windows_sink
    _speaking(monkeypatch)
    monkeypatch.setattr(
        windows,
        "_run_backend_process",
        lambda argv, stdout_capture, **_: (stdout_capture.extend(b"out\n"), code)[1],
    )
    state["steps"] = [_run(root, "", redirect=profile_temp / "tsc.log", scratch_log=True, output=_report(**arms))]
    assert call() == status
    assert (profile_temp / "tsc.log").read_text() == "out\n"
    assert capsys.readouterr().out == printed


@pytest.mark.parametrize(
    ("arms", "printed", "status"), [({"failure": "FAILED"}, "FAILED\n", 0), ({"success": "CLEAN"}, "", 1)]
)
def test_a_scratch_log_that_cannot_be_created_still_prints_the_report(
    windows_sink, profile_temp, capsys, monkeypatch, arms, printed, status
):
    state, _, call, root = windows_sink
    launched: list[str] = []
    _speaking(monkeypatch, launched=launched)
    real = Path.write_bytes

    def refuse(self, data):
        if self.name == "tsc.log":
            raise PermissionError(13, "Permission denied")
        return real(self, data)

    monkeypatch.setattr(Path, "write_bytes", refuse)
    state["steps"] = [_run(root, "", redirect=profile_temp / "tsc.log", scratch_log=True, output=_report(**arms))]
    assert call() == status
    assert launched == []
    assert capsys.readouterr().out == printed


@pytest.mark.parametrize(
    "changes",
    [
        {"kind": "tail", "count": 3},
        {"merge_stderr": True},
        {"stages": [["grep", "x"]]},
        {"status_label": "exit="},
        {"status_from_core": True},
    ],
)
def test_a_redirect_takes_no_output_handling_beyond_a_trailing_report(windows_sink, profile_temp, monkeypatch, changes):
    state, _, call, root = windows_sink
    launched: list[str] = []
    _speaking(monkeypatch, launched=launched)
    state["steps"] = [
        _run(
            root,
            "",
            redirect=profile_temp / "tsc.log",
            scratch_log=True,
            output=_report(success="CLEAN", **changes),
        )
    ]
    with pytest.raises(RestrictedPytestError):
        call()
    assert launched == []
    assert not (profile_temp / "tsc.log").exists()


def _relayed(script: str, deadline: float) -> tuple[str, int | None, BaseException | None]:
    import io
    import subprocess
    import time

    from codex_plugin_scanner.guard.runtime import host_steps

    process = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, stdin=subprocess.DEVNULL)
    captured = io.StringIO()
    previous, sys.stdout = sys.stdout, captured
    status: int | None = None
    failure: BaseException | None = None
    try:
        status = host_steps._relay_output(process, time.monotonic() + deadline)
    except subprocess.TimeoutExpired as error:
        failure = error
        process.kill()
        process.wait()
    finally:
        sys.stdout = previous
    return captured.getvalue(), status, failure


def test_a_captured_git_step_keeps_bytes_that_are_not_utf8():
    text, status, failure = _relayed(
        "import sys; sys.stdout.buffer.write(b'caf\\xe9 \\xc3\\xa9\\n'); sys.exit(3)", deadline=30
    )

    assert failure is None
    assert status == 3
    assert text.encode("utf-8", "surrogateescape") == b"caf\xe9 \xc3\xa9\n"


def test_a_captured_git_step_that_times_out_keeps_what_it_printed():
    text, status, failure = _relayed(
        "import sys, time; sys.stdout.write('first\\n'); sys.stdout.flush(); time.sleep(60)", deadline=3
    )

    assert failure is not None
    assert status is None
    assert text == "first\n"


def test_a_captured_git_step_past_its_deadline_keeps_output_already_printed():
    import io
    import subprocess
    import time

    from codex_plugin_scanner.guard.runtime import host_steps

    process = subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdout.write('first\\n')"],
        stdout=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
    )
    process.wait()
    captured = io.StringIO()
    previous, sys.stdout = sys.stdout, captured
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            host_steps._relay_output(process, time.monotonic() - 1)
    finally:
        sys.stdout = previous

    assert captured.getvalue() == "first\n"
