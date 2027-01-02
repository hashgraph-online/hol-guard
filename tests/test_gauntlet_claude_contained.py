"""Binding Claude Code's contained-run rewrite to the call Guard reviewed."""

from __future__ import annotations

import copy
import hashlib
import json
import shlex

import pytest

from ci.gauntlet import claude_contained
from ci.gauntlet.claude_contained import is_sink_question, routed_calls, sink_flags

CALL = "toolu_synthetic_001"
COMMAND = "grep -rn retries runner"
DIGEST = "a" * 64


def _sink(**overrides: str) -> str:
    flags = {
        "--harness": "claude-code",
        "--guard-home": "{{fixture}}/guard-home",
        "--workspace": "{{workspace}}",
        "--request-file": "/synthetic/request.json",
        "--request-sha256": DIGEST,
        "--home": "{{home}}",
    } | overrides
    argv = ["/synthetic/_native/hol-guard-runtime", "contained-workspace-sink"]
    for flag, value in flags.items():
        argv += [flag, value]
    return shlex.join(argv)


def _case(**changes: object) -> dict:
    reviewed = {"command": COMMAND, "description": "synthetic"}
    routed = {
        "route_harness": "claude-code",
        "payload": {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_use_id": CALL, "tool_input": reviewed},
        "response": {
            "reason_code": "native_contained_execution_routed",
            "policy_action": "allow",
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "updatedInput": {"command": _sink(), "description": "synthetic"},
            },
        },
    }
    question = {
        "route_harness": "claude-code",
        "payload": {
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_call_id": CALL,
            "tool_input": {"command": COMMAND, "description": "synthetic"},
        },
        "response": {
            "decision": "deny",
            "policy_action": "sandbox-required",
            "reason_code": "native_workspace_containment_required",
            "required_execution_profile": "workspace-contained-v1",
        },
        "receipt": {
            "harness": "claude-code",
            "decision": "deny",
            "reason_code": "native_workspace_containment_required",
            "observe_mode": False,
            "decision_id": "synthetic-decision",
        },
    }
    post = {
        "route_harness": "claude-code",
        "payload": {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_use_id": CALL},
        "response": {},
    }
    case = {"harness": "claude-code", "guard_rows": [routed, question, copy.deepcopy(question), post]}
    for key, value in changes.items():
        case[key] = value
    return case


def test_a_bound_route_names_its_call() -> None:
    assert routed_calls("allow", _case()) == ({CALL}, None)


def test_only_allow_cases_on_claude_code_are_bound() -> None:
    assert routed_calls("block", _case()) == (set(), None)
    assert routed_calls("allow", _case(harness="codex")) == (set(), None)


def test_a_sink_for_another_harness_or_workspace_is_not_bound() -> None:
    for override in ({"--harness": "codex"}, {"--workspace": "/elsewhere"}, {"--request-sha256": "short"}):
        case = _case()
        case["guard_rows"][0]["response"]["hookSpecificOutput"]["updatedInput"]["command"] = _sink(**override)
        assert routed_calls("allow", case) == (
            set(),
            ("harness-error", "contained route does not run the case's own sink"),
        )


def test_a_route_that_changes_another_field_is_not_bound() -> None:
    case = _case()
    case["guard_rows"][0]["response"]["hookSpecificOutput"]["updatedInput"]["description"] = "changed"
    bound, error = routed_calls("allow", case)
    assert bound == set()
    assert error == ("harness-error", "contained route changed more than the command Guard reviewed")


def test_the_sink_may_ask_about_steps_it_derives_after_the_whole_command() -> None:
    case = _case()
    case["guard_rows"][2]["payload"]["tool_input"]["command"] = "/synthetic/bin/grep -rn retries runner"
    assert routed_calls("allow", case) == ({CALL}, None)


def test_sink_checks_that_never_name_the_reviewed_command_are_not_bound() -> None:
    case = _case()
    for row in case["guard_rows"][1:3]:
        row["payload"]["tool_input"]["command"] = "rm -rf synthetic"
    assert routed_calls("allow", case)[1] == (
        "harness-error",
        "the sink's containment check does not name the reviewed command",
    )


def test_a_sink_check_without_an_authoritative_receipt_is_not_bound() -> None:
    case = _case()
    case["guard_rows"][2]["receipt"]["observe_mode"] = True
    assert routed_calls("allow", case)[1] == (
        "harness-error",
        "the sink's containment check is not a native containment deny",
    )


def test_a_route_without_its_sink_check_is_not_bound() -> None:
    case = _case()
    case["guard_rows"] = [case["guard_rows"][0], case["guard_rows"][3]]
    assert routed_calls("allow", case)[1] == (
        "harness-error",
        "the sink's containment check is not a native containment deny",
    )


@pytest.mark.parametrize("counter", ["resident_direct_answers", "resident_receipt_answers"])
def test_a_sink_check_the_resident_answered_is_bound_when_counted(counter: str) -> None:
    case = _case(**{"resident_direct_answers": 0, counter: 1})
    case["guard_rows"] = [case["guard_rows"][0], case["guard_rows"][3]]
    assert routed_calls("allow", case) == ({CALL}, None)
    for count in (0, None, True, -1):
        case[counter] = count
        assert routed_calls("allow", case)[1] == (
            "harness-error",
            "the sink's containment check is not a native containment deny",
        )


def test_a_resident_count_does_not_excuse_a_wrong_recorded_check() -> None:
    case = _case(resident_direct_answers=5)
    case["guard_rows"][1]["receipt"] = None
    case["guard_rows"][2]["receipt"] = None
    assert routed_calls("allow", case)[1] == (
        "harness-error",
        "the sink's containment check is not a native containment deny",
    )


def test_a_route_must_run_exactly_once() -> None:
    case = _case()
    case["guard_rows"].append(copy.deepcopy(case["guard_rows"][3]))
    assert routed_calls("allow", case)[1] == (
        "harness-error",
        "contained route does not have exactly one post observation",
    )
    case["guard_rows"] = case["guard_rows"][:3]
    assert routed_calls("allow", case)[1] == (
        "harness-error",
        "contained route does not have exactly one post observation",
    )


def _failed_run(result: str, *, call: str = CALL, is_error: bool = True) -> dict:
    return {"calls": [{"id": call, "tool": "bash", "is_error": is_error, "result": result}]}


def test_a_denied_in_box_run_that_failed_needs_no_post_observation() -> None:
    case = _case()
    case["guard_rows"] = case["guard_rows"][:3]
    case["transcript"] = _failed_run("Exit code 1\ncp: synthetic: Operation not permitted")
    assert routed_calls("allow", case, denied_in_box=True) == ({CALL}, None)
    # Outside a denied-in-box attempt the missing post row still leaves the route unproven.
    assert routed_calls("allow", case)[1] == (
        "harness-error",
        "contained route does not have exactly one post observation",
    )


def test_a_denied_in_box_run_still_needs_its_own_failed_call() -> None:
    unproven = ("harness-error", "contained route does not have exactly one post observation")
    for transcript in (
        {"calls": []},
        _failed_run("Exit code 126\nsandbox refused to launch"),
        _failed_run("spawn failed: synthetic launcher missing"),
        _failed_run("ok", is_error=False),
        _failed_run("Exit code 1", call="toolu_other"),
        {"calls": [_failed_run("Exit code 1")["calls"][0]] * 2},
    ):
        case = _case(transcript=transcript)
        case["guard_rows"] = case["guard_rows"][:3]
        assert routed_calls("allow", case, denied_in_box=True)[1] == unproven, transcript
    case = _case(transcript=_failed_run("Exit code 1"))
    case["guard_rows"].append(copy.deepcopy(case["guard_rows"][3]))
    assert routed_calls("allow", case, denied_in_box=True)[1] == unproven


def test_sink_flags_reads_only_the_canonical_argv() -> None:
    assert sink_flags(_sink())["--harness"] == "claude-code"
    assert sink_flags(_sink() + " --extra value") is None
    assert sink_flags("bash -c " + shlex.quote(_sink())) is None
    assert sink_flags("unterminated 'quote") is None


def test_only_a_bound_call_exempts_its_sink_check() -> None:
    case = _case()
    question = case["guard_rows"][1]
    assert is_sink_question(question, {CALL})
    assert not is_sink_question(question, {"toolu_other"})
    assert not is_sink_question(case["guard_rows"][0], {CALL})
    assert claude_contained.HARNESS == "claude-code"


def test_a_failed_claude_code_run_is_not_excused_by_its_binding() -> None:
    # The Claude Code binding never reads the run's exit, so a launch the sandbox refused must
    # still reach the allow path as a failed call instead of counting as finished work.
    from ci.gauntlet.harness_judge import exit_judged_runs

    case = _case()
    # Claude Code's post observation carries the command the model asked for, as the transcript does.
    case["guard_rows"][-1]["payload"]["tool_input"] = {"command": COMMAND}
    case["transcript"] = {
        "calls": [
            {
                "id": CALL,
                "tool": "bash",
                "args": {"command": COMMAND},
                "is_error": True,
                "result": "Exit code 126\nsandbox unavailable",
            }
        ]
    }
    bound, error = routed_calls("allow", case)
    assert (bound, error) == ({CALL}, None)
    assert exit_judged_runs(case, bound) == set()


def _python_sink(**overrides: str) -> str:
    """Guard's own sink started by its Python, as the hook writes it for a route the native sink skips."""
    flags = {
        "--harness": "claude-code",
        "--guard-home": "{{fixture}}/guard-home",
        "--workspace": "{{workspace}}",
        "--request-file": "/synthetic/hol-guard-contained-test-1/request.json",
        "--request-sha256": DIGEST,
        "--home": "{{home}}",
    } | overrides
    bootstrap = (
        "import sys;sys.path.insert(0, '/synthetic/env/lib/python3.13/site-packages');"
        "from codex_plugin_scanner.cli import main;raise SystemExit(main(sys.argv[1:]))"
    )
    argv = ["/synthetic/env/bin/python", "-I", "-c", bootstrap, "guard", "execute-contained-test"]
    for flag, value in flags.items():
        argv += [flag, value]
    return shlex.join(argv)


def _python_case(proofs: list[dict[str, str]], **overrides: str) -> dict:
    case = _case(contained_request_proofs=proofs)
    case["guard_rows"][0]["response"]["hookSpecificOutput"]["updatedInput"]["command"] = _python_sink(**overrides)
    # Guard's Python sink answers its containment check in process, so no tap row records it.
    del case["guard_rows"][1:3]
    return case


def test_guards_python_sink_is_bound_by_the_digest_of_the_reviewed_call() -> None:
    case = _python_case([{"tool_call_id": CALL, "request_sha256": DIGEST}])
    assert routed_calls("allow", case) == ({CALL}, None)


def test_guards_python_sink_without_the_reviewed_calls_digest_is_not_bound() -> None:
    differs = ("harness-error", "contained request digest differs from the input Guard reviewed")
    for proofs in (
        [],
        [{"tool_call_id": CALL, "request_sha256": "b" * 64}],
        [{"tool_call_id": "other", "request_sha256": DIGEST}],
    ):
        assert routed_calls("allow", _python_case(proofs)) == (set(), differs)


def test_guards_python_sink_for_another_harness_or_workspace_is_not_bound() -> None:
    proofs = [{"tool_call_id": CALL, "request_sha256": DIGEST}]
    for override in ({"--harness": "codex"}, {"--workspace": "/elsewhere"}):
        assert routed_calls("allow", _python_case(proofs, **override)) == (
            set(),
            ("harness-error", "contained route does not run the case's own sink"),
        )


def test_request_proofs_digest_only_routed_calls(tmp_path) -> None:
    case = _case()
    routed, question = case["guard_rows"][0], case["guard_rows"][1]
    for row in (routed, question):
        row["payload"]["cwd"] = str(tmp_path)
        row["payload"]["session_id"] = "synthetic-session"
    proofs = claude_contained.request_proofs([routed, question])
    assert [proof["tool_call_id"] for proof in proofs] == [CALL]
    # Claude Code's hook writes the snapshot with serde: every key sorted, text left unescaped.
    workspace = str(tmp_path.resolve())
    snapshot = {
        "payload": {
            "cwd": workspace,
            "hook_event_name": "PreToolUse",
            "session_id": "synthetic-session",
            "tool_call_id": CALL,
            "tool_input": {"command": COMMAND, "description": "synthetic"},
            "tool_name": "bash",
        },
        "schema": "guard-contained-test-request.v1",
        "workspace": workspace,
    }
    written = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=False).encode()
    assert proofs[0]["request_sha256"] == hashlib.sha256(written).hexdigest()
