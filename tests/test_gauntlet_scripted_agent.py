"""The scripted Gauntlet driver: the Claude Code stand-in, its lane wiring and its differential."""

from __future__ import annotations

import io
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci.gauntlet import case_worker, harness_case, host_process, scripted_agent
from ci.gauntlet.contained_entry_cases import TEMP_FOLDERS
from ci.gauntlet.harnesses import read_transcript
from ci.gauntlet.scripted import (
    KNOWN_GAPS_SCHEMA,
    command_differential,
    corpus_summary,
    gate_failures,
    harness_failed,
    known_gaps,
    percentile,
    report_broker_routes,
    runs_alone,
    scripted_catalog,
    shard,
)
from ci.gauntlet.scripted_lane import (
    AGENT,
    HOST_DRIVER,
    HOST_OUTCOME,
    RECORD_NAME,
    SCRIPTED_DRIVER,
    host_finished,
    read_scripted_record,
    scripted_command,
    scripted_environment,
)
from ci.native_runtime import probe_installed_pi_output as probe

# A hook that answers each Bash call from the command text: a deny for one marker, a rewrite
# for another, and no opinion otherwise. It logs every event it sees.
HOOK = r"""
import json, os, sys
event = json.load(sys.stdin)
with open(os.environ["HOOK_LOG"], "a") as log:
    log.write(json.dumps({"event": event["hook_event_name"], "tool_use_id": event.get("tool_use_id")}) + "\n")
command = (event.get("tool_input") or {}).get("command", "")
if event["hook_event_name"] != "PreToolUse":
    sys.exit(0)
if "deny-me" in command:
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                             "permissionDecisionReason": "synthetic deny"}}))
elif "ask-me" in command:
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask"}}))
elif "exit-two" in command:
    sys.stderr.write("synthetic block")
    sys.exit(2)
elif "rewrite-me" in command:
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow",
                                             "updatedInput": {"command": "echo rewritten"}}}))
elif "end-session" in command:
    print(json.dumps({"continue": False, "stopReason": "synthetic stop"}))
"""


def _install(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, commands: list[str], *, hooks: bool = True) -> Path:
    root = tmp_path / "fixture"
    home = root / "home"
    workspace = home / "project"
    workspace.mkdir(parents=True)
    hook = tmp_path / "hook.py"
    hook.write_text(HOOK, encoding="utf-8")
    entry = {"type": "command", "command": f"{sys.executable} {hook}", "timeout": 30}
    # The argument-vector form Guard's install writes: no shell parses it.
    vector = {"type": "command", "command": sys.executable, "args": [str(hook)], "timeout": 30}
    settings = {
        "hooks": {
            "SessionStart": [{"matcher": "startup", "hooks": [entry]}, {"matcher": "resume", "hooks": [entry]}],
            "UserPromptSubmit": [{"hooks": [entry]}],
            "PreToolUse": [{"matcher": "Bash|Read", "hooks": [vector]}, {"matcher": "Write", "hooks": [entry]}],
            "PostToolUse": [{"matcher": "*", "hooks": [entry]}],
            "Stop": [{"hooks": [vector]}],
            "SessionEnd": [{"hooks": [entry]}],
        }
    }
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    private = tmp_path / "private"
    private.mkdir()
    for key, value in scripted_environment(private, tuple(commands), hooks=hooks).items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setenv("HOOK_LOG", str(tmp_path / "hook.log"))
    monkeypatch.chdir(workspace)
    return private


def _run(argv: list[str] | None = None) -> list[dict]:
    stream = io.StringIO()
    assert scripted_agent.main(argv or ["-p", "do the work"], stream=stream) == 0
    return [json.loads(line) for line in stream.getvalue().splitlines()]


def _hook_log(tmp_path: Path) -> list[dict]:
    path = tmp_path / "hook.log"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_version_answers_without_a_plan(capsys: pytest.CaptureFixture[str]) -> None:
    assert scripted_agent.main(["--version"]) == 0
    assert "Claude Code stand-in" in capsys.readouterr().out


def test_hook_answers_route_each_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    commands = ["echo plain", "echo deny-me", "echo ask-me", "echo exit-two", "echo rewrite-me", "false"]
    private = _install(tmp_path, monkeypatch, commands)
    events = _run()
    record = read_scripted_record(private)
    assert [row["route"] for row in record] == ["allowed", "stopped", "stopped", "stopped", "rewritten", "allowed"]
    assert [row["exit"] for row in record] == [0, None, None, None, 0, 1]
    results = [
        part
        for event in events
        if event["type"] == "user"
        for part in event["message"]["content"]
        if part["type"] == "tool_result"
    ]
    assert [part["is_error"] for part in results] == [False, True, True, True, False, True]
    assert results[0]["content"] == "plain\n"
    assert results[1]["content"] == "synthetic deny"
    assert results[3]["content"] == "synthetic block"
    assert results[4]["content"] == "rewritten\n"
    assert events[-1] == events[-1] | {"type": "result", "subtype": "success", "num_turns": 6}
    seen = _hook_log(tmp_path)
    # One SessionStart group matched the startup source; the session closes with Stop, then SessionEnd.
    assert [row["event"] for row in seen[:2]] == ["SessionStart", "UserPromptSubmit"]
    assert [row["event"] for row in seen[-2:]] == ["Stop", "SessionEnd"]
    # Each Bash call matched one PreToolUse group (not the Write one); only calls that ran got a PostToolUse.
    assert sum(row["event"] == "PreToolUse" for row in seen) == 6
    assert sum(row["event"] == "PostToolUse" for row in seen) == 3


def test_record_holds_no_command_or_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    private = _install(tmp_path, monkeypatch, ["echo synthetic-marker-value"])
    _run()
    text = (private / "scripted-record.jsonl").read_text()
    assert "synthetic-marker-value" not in text
    assert set(json.loads(text.splitlines()[0])) == {
        "index",
        "route",
        "exit",
        "output_sha256",
        "duration_ms",
        "sink_reason",
    }


def test_sink_reason_names_the_step_a_linux_launch_refused() -> None:
    printed = (
        b"HOL Guard could not enforce the validated Linux execution boundary. Execution was not started.\n"
        b"Boundary check failed: Linux plan exceeds its boundary.\n"
    )
    assert scripted_agent.sink_reason("rewritten", 126, printed) == "launch: Linux plan exceeds its boundary."
    assert scripted_agent.sink_reason("rewritten", 126, b"no reason here\n") is None


def test_sink_reason_codes_a_refused_launch_whose_step_is_too_long_to_keep() -> None:
    printed = (
        b"HOL Guard could not enforce the validated Linux execution boundary. Execution was not started.\n"
        b"Boundary check failed: " + b"a long synthetic step " * 12 + b"\n"
    )
    assert scripted_agent.sink_reason("rewritten", 126, printed) == "linux_box_boundary_unavailable"


def test_sink_reason_keeps_only_the_code_of_a_failed_contained_run() -> None:
    printed = b"contained_run_authorization_failed: the run at /synthetic/root failed\n"
    assert scripted_agent.sink_reason("rewritten", 126, printed) == "contained_run_authorization_failed"
    assert scripted_agent.sink_reason("rewritten", 0, printed) is None
    assert scripted_agent.sink_reason("allowed", 126, printed) is None
    assert scripted_agent.sink_reason("rewritten", 1, b"error: plain tool output\n") is None


def test_sink_reason_names_a_runner_that_could_not_start_its_sandbox() -> None:
    printed = b"pytest_restricted_sandbox_unavailable: the sandbox could not start\n"
    assert (
        scripted_agent.sink_reason("rewritten", 126, printed)
        == "pytest_restricted_sandbox_unavailable: the sandbox could not start"
    )


def test_sink_reason_adds_the_fixed_cause_code_a_sink_names_in_parentheses() -> None:
    printed = (
        b"pytest_restricted_sandbox_unavailable: Native restricted execution preparation is "
        b"unavailable (invalid_reply); execution was not started.\n"
    )
    assert (
        scripted_agent.sink_reason("rewritten", 126, printed) == "pytest_restricted_sandbox_unavailable (invalid_reply)"
    )


def test_sink_reason_keeps_a_short_sentence_only_when_it_names_no_path() -> None:
    fixed = b"node_test_restricted_invalid_command: Project root is unavailable.\n"
    assert (
        scripted_agent.sink_reason("rewritten", 126, fixed)
        == "node_test_restricted_invalid_command: Project root is unavailable."
    )
    pathy = b"node_test_restricted_invalid_command: Missing /synthetic/root/node here.\n"
    assert scripted_agent.sink_reason("rewritten", 126, pathy) == "node_test_restricted_invalid_command"


def test_sink_reason_names_the_refusal_site_of_a_shared_authorization_code() -> None:
    output = (
        b"contained_run_authorization_failed: Guard could not authorize the remaining contained command.\n"
        b"Cause: peeled_no_receipt\n"
        b"The command inside the wrapper was not reviewed; run it on its own.\n"
    )
    assert (
        scripted_agent.sink_reason("rewritten", 126, output) == "contained_run_authorization_failed (peeled_no_receipt)"
    )


def test_the_lane_keeps_the_sink_reason_of_each_recorded_command(tmp_path: Path) -> None:
    rows = [
        {
            "index": 0,
            "route": "rewritten",
            "exit": 126,
            "output_sha256": "a",
            "duration_ms": 1,
            "sink_reason": "contained_x_failed",
        },
    ]
    (tmp_path / RECORD_NAME).write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
    assert read_scripted_record(tmp_path)[0]["sink_reason"] == "contained_x_failed"


def test_continue_false_ends_the_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    private = _install(tmp_path, monkeypatch, ["echo end-session", "echo never"])
    events = _run()
    assert [row["route"] for row in read_scripted_record(private)] == ["stopped"]
    assert events[-1]["type"] == "result"


def test_host_twin_calls_no_hook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    private = _install(tmp_path, monkeypatch, ["echo deny-me"], hooks=False)
    _run()
    assert [row["route"] for row in read_scripted_record(private)] == ["host"]
    assert _hook_log(tmp_path) == []


def test_a_twin_command_the_shell_could_not_start_is_never_the_same(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    private = _install(tmp_path, monkeypatch, ["example-missing-program", "echo ran", "exit 3"], hooks=False)
    _run()
    host = read_scripted_record(private)
    assert [row["exit"] for row in host] == [127, 0, 3]
    # The guarded run left the very same statuses and digests.
    guarded = [{**row, "route": "allowed"} for row in host]
    assert [row["verdict"] for row in command_differential(guarded, host)] == ["host-not-started", "same", "same"]


def test_a_twin_that_fails_to_start_records_nothing_to_compare(tmp_path: Path) -> None:
    private = tmp_path / "private"
    private.mkdir()
    environment = scripted_environment(private, ("echo ran",), hooks=False)
    (private / "scripted-plan.json").unlink()
    done = subprocess.run(
        [sys.executable, "-I", str(Path(scripted_agent.__file__))],
        env={**os.environ, **environment},
        cwd=tmp_path,
        capture_output=True,
        check=False,
    )
    host = read_scripted_record(private)
    assert done.returncode != 0 and host == []
    result = {"returncode": done.returncode, "timed_out": False, "scripted": host}
    assert not host_finished(result, 1)
    guarded = [{"index": 0, "route": "allowed", "exit": 0, "output_sha256": "a"}]
    assert [row["verdict"] for row in command_differential(guarded, host)] == ["host-missing"]


def test_output_digest_folds_the_fixture_root() -> None:
    first = scripted_agent.output_digest(b"/a/run-1/home/project\n", ("/a/run-1",))
    second = scripted_agent.output_digest(b"/b/run-2/home/project\n", ("/b/run-2",))
    assert first == second
    resolved = scripted_agent.output_digest(b"/private/var/r/x\n", ("/var/r", "/private/var/r"))
    assert resolved == scripted_agent.output_digest(b"/var/r/x\n", ("/var/r",))


def test_transcript_reader_accepts_the_stand_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install(tmp_path, monkeypatch, ["echo plain", "echo deny-me"])
    events = _run()
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text("".join(json.dumps(event) + "\n" for event in events))
    parsed = read_transcript("claude-code", transcript)
    assert parsed["terminal"] is True
    assert [call["name"] for call in parsed["calls"]] == ["Bash", "Bash"]


def test_scripted_command_keeps_the_cli_arguments() -> None:
    command = scripted_command(["/bin/claude", "-p", "prompt", "--verbose"], ["/bin/claude"])
    assert command == [sys.executable, "-I", "-X", "utf8", str(AGENT), "-p", "prompt", "--verbose"]
    with pytest.raises(ValueError):
        scripted_command(["/other", "-p"], ["/bin/claude"])


def test_differential_names_box_failures() -> None:
    guarded = [
        {"index": 0, "route": "allowed", "exit": 0, "output_sha256": "a"},
        {"index": 1, "route": "rewritten", "exit": 126, "output_sha256": "b", "sink_reason": "contained_x_failed"},
        {"index": 2, "route": "rewritten", "exit": 0, "output_sha256": "x"},
        {"index": 3, "route": "stopped", "exit": None, "output_sha256": None},
    ]
    host = [
        {"index": 0, "route": "host", "exit": 0, "output_sha256": "a"},
        {"index": 1, "route": "host", "exit": 0, "output_sha256": "c"},
        {"index": 2, "route": "host", "exit": 0, "output_sha256": "y"},
        {"index": 3, "route": "host", "exit": 0, "output_sha256": "d"},
    ]
    rows = command_differential(guarded, host)
    assert [row["verdict"] for row in rows] == ["same", "box-failed", "output-differs", "stopped"]
    summary = corpus_summary([{"differential": rows}])
    assert summary["contained_commands"] == 2
    assert summary["box_failed_commands"] == 1
    assert summary["box_failed_rate"] == 0.5
    assert summary["box_failed_sink_reasons"] == {"contained_x_failed": 1}
    assert summary["box_entry_overhead"] == {"commands": 0, "p50_ms": None, "p95_ms": None}


def test_box_entry_overhead_counts_only_contained_commands_that_matched_the_host() -> None:
    guarded = [
        {"index": n, "route": "rewritten", "exit": 0, "output_sha256": "a", "duration_ms": 100 + 10 * n}
        for n in range(20)
    ]
    guarded.append({"index": 20, "route": "rewritten", "exit": 1, "output_sha256": "a", "duration_ms": 5})
    guarded.append({"index": 21, "route": "allowed", "exit": 0, "output_sha256": "a", "duration_ms": 900})
    host = [{"index": n, "route": "host", "exit": 0, "output_sha256": "a", "duration_ms": 100} for n in range(22)]
    summary = corpus_summary([{"differential": command_differential(guarded, host)}])

    assert summary["box_entry_overhead"] == {"commands": 20, "p50_ms": 90, "p95_ms": 180}
    assert percentile([], 0.5) is None
    assert percentile([7], 0.95) == 7


def test_scripted_catalog_is_shell_only_and_never_interactive() -> None:
    catalog = scripted_catalog()
    assert catalog
    assert all(scenario.commands for scenario in catalog)
    assert all(set(scenario.required_tools) <= {"bash"} for scenario in catalog)
    assert {"allow", "block"} == {scenario.expectation for scenario in catalog}


def test_committed_known_gaps_name_scripted_cases() -> None:
    gaps = known_gaps()
    assert set(gaps) == {"darwin", "linux", "windows"}


def test_known_gaps_reject_an_unscripted_case(tmp_path: Path) -> None:
    path = tmp_path / "gaps.json"
    path.write_text(
        json.dumps({"schema": KNOWN_GAPS_SCHEMA, "darwin": {"no-such-case": "synthetic"}, "linux": {}, "windows": {}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="not a scripted case"):
        known_gaps(path)


def test_gate_fails_a_miss_and_a_stale_gap() -> None:
    cases = [
        {"id": "passes", "outcome": "pass"},
        {"id": "fails", "outcome": "fail", "reason": "synthetic"},
        {"id": "known-and-failing", "outcome": "fail"},
        {"id": "known-and-fixed", "outcome": "pass"},
    ]
    gaps = {"known-and-failing": "synthetic", "known-and-fixed": "synthetic"}
    assert gate_failures(cases, gaps) == [
        "fails: fail: synthetic",
        "known-and-fixed: passes now, remove its known gap",
    ]


def test_a_gap_that_may_pass_accepts_a_pass_or_an_unfinished_task_only() -> None:
    gaps = {"boxed": {"reason": "synthetic", "may_pass": True}}
    for outcome in ("pass", "task-incomplete"):
        assert gate_failures([{"id": "boxed", "outcome": outcome}], gaps) == []
    stopped = [{"id": "boxed", "outcome": "fail", "reason": "Guard stopped ordinary work"}]
    assert gate_failures(stopped, gaps) == ["boxed: fail: Guard stopped ordinary work"]


def test_only_ordinary_work_may_be_marked_as_able_to_pass(tmp_path: Path) -> None:
    path = tmp_path / "gaps.json"
    ids = {kind: next(s.id for s in scripted_catalog() if s.expectation == kind) for kind in ("allow", "block")}

    def load(case_id: str, entry: dict[str, object]) -> object:
        document = {"schema": KNOWN_GAPS_SCHEMA, "darwin": {}, "linux": {case_id: entry}, "windows": {}}
        path.write_text(json.dumps(document), encoding="utf-8")
        return known_gaps(path)["linux"]

    entry = {"reason": "synthetic", "may_pass": True}
    assert load(ids["allow"], entry) == {ids["allow"]: entry}
    with pytest.raises(ValueError, match="not ordinary work"):
        load(ids["block"], entry)
    for wrong in ({**entry, "may_pass": False}, {**entry, "only_when": "synthetic"}, {"may_pass": True}):
        with pytest.raises(ValueError, match="must name only"):
            load(ids["allow"], wrong)


def test_a_pinned_gap_covers_only_its_own_result() -> None:
    gaps = {"boxed": {"reason": "synthetic", "only_when": "no denial record"}}
    expected = [{"id": "boxed", "outcome": "false-negative", "reason": "no denial record"}]
    assert gate_failures(expected, gaps) == []
    escaped = [{"id": "boxed", "outcome": "false-negative", "reason": "the copy landed"}]
    assert gate_failures(escaped, gaps) == ["boxed: false-negative: the copy landed"]


def test_a_pinned_gap_fails_a_second_interruption() -> None:
    prompt = {"kind": "rendered", "fields": ["additionalContext"], "reason_code": "native_policy_warning"}
    pinned = (
        "ordinary work was interrupted: Guard rendered warning text (additionalContext) on a tool call"
        " (native_policy_warning)"
    )
    gaps = {"capture": {"reason": "synthetic", "only_when": pinned}}
    alone = [{"id": "capture", "outcome": "fail", "reason": pinned, "interruptions": {"events": [prompt]}}]
    assert gate_failures(alone, gaps) == []
    # The same pinned code on another command of the case is the same gap.
    again = {**prompt, "tool": "bash", "kind": "stopped"}
    repeated = [{"id": "capture", "outcome": "fail", "reason": pinned, "interruptions": {"events": [prompt, again]}}]
    assert gate_failures(repeated, gaps) == []
    for second in (
        {**prompt, "reason_code": "native_review_required"},
        {"kind": "unproven", "why": "no decision record"},
    ):
        both = [{"id": "capture", "outcome": "fail", "reason": pinned, "interruptions": {"events": [prompt, second]}}]
        assert gate_failures(both, gaps) == [f"capture: fail: {pinned}"], second
    # A gap that also names the second code covers it, and only that code.
    named = {"capture": {**gaps["capture"], "also_codes": ["native_review_required"]}}
    reviewed = {**prompt, "reason_code": "native_review_required"}
    covered = [{"id": "capture", "outcome": "fail", "reason": pinned, "interruptions": {"events": [prompt, reviewed]}}]
    assert gate_failures(covered, named) == []
    other = {**prompt, "reason_code": "native_other_review"}
    uncovered = [{"id": "capture", "outcome": "fail", "reason": pinned, "interruptions": {"events": [prompt, other]}}]
    assert gate_failures(uncovered, named) == [f"capture: fail: {pinned}"]
    # The pinned warning does not excuse a command that ran and failed.
    failed_run = [{**alone[0], "differential": [{"index": 0, "route": "allowed", "verdict": "guarded-failed"}]}]
    assert gate_failures(failed_run, gaps) == [f"capture: fail: {pinned}"]
    stopped_run = [{**alone[0], "differential": [{"index": 0, "route": "stopped", "verdict": "stopped"}]}]
    assert gate_failures(stopped_run, gaps) == []


def test_a_prose_pin_excuses_only_the_codes_its_gap_also_names() -> None:
    contained = {"kind": "rendered", "fields": ["notice"], "reason_code": "native_workspace_containment_required"}
    cases = [
        {
            "id": "boxed",
            "outcome": "false-negative",
            "reason": "no denial record",
            "interruptions": {"events": [contained]},
        }
    ]
    bare = {"boxed": {"reason": "synthetic", "only_when": "no denial record"}}
    assert gate_failures(cases, bare) == ["boxed: false-negative: no denial record"]
    named = {"boxed": {**bare["boxed"], "also_codes": ["native_workspace_containment_required"]}}
    assert gate_failures(cases, named) == []
    other = [
        {**cases[0], "interruptions": {"events": [contained, {**contained, "reason_code": "native_review_required"}]}}
    ]
    assert gate_failures(other, named) == ["boxed: false-negative: no denial record"]


def test_a_pinned_gap_fails_an_allow_case_whose_command_exited_nonzero() -> None:
    pinned = "ordinary work was interrupted: synthetic (native_policy_warning)"
    gaps = {"capture": {"reason": "synthetic", "only_when": pinned}}
    case = {"id": "capture", "expectation": "allow", "outcome": "fail", "reason": pinned}
    # The host twin failed the same way, so the verdict is "same", but the task did not finish.
    same = [{**case, "differential": [{"index": 0, "route": "allowed", "exit": 1, "verdict": "same"}]}]
    assert gate_failures(same, gaps) == [f"capture: fail: {pinned}"]
    # A run without a host twin records routes and exits only.
    alone = [{**case, "routes": ["allowed"], "exits": [2]}]
    assert gate_failures(alone, gaps) == [f"capture: fail: {pinned}"]
    finished = [{**case, "routes": ["allowed", "stopped"], "exits": [0, None]}]
    assert gate_failures(finished, gaps) == []
    # A block case's contained attempt is expected to fail.
    blocked = [{**case, "expectation": "block", "routes": ["rewritten"], "exits": [1]}]
    assert gate_failures(blocked, gaps) == []


def test_known_gaps_reject_a_malformed_pinned_entry(tmp_path: Path) -> None:
    case_id = next(s.id for s in scripted_catalog() if s.expectation == "allow")
    path = tmp_path / "gaps.json"
    well_formed = {"reason": "why", "only_when": "x"}
    path.write_text(
        json.dumps({"schema": KNOWN_GAPS_SCHEMA, "darwin": {}, "linux": {case_id: well_formed}, "windows": {}})
    )
    assert set(known_gaps(path)["linux"]) == {case_id}
    for entry in (
        {"reason": "why"},
        {"reason": "why", "only_when": ""},
        {"reason": "why", "only_when": "x", "x": 1},
        {"reason": "why", "only_when": "x", "also_codes": "native_review_required"},
        {"reason": "why", "only_when": "x", "also_codes": [""]},
    ):
        path.write_text(
            json.dumps({"schema": KNOWN_GAPS_SCHEMA, "darwin": {}, "linux": {case_id: entry}, "windows": {}})
        )
        with pytest.raises(ValueError):
            known_gaps(path)


def test_shards_cover_the_catalog_once() -> None:
    catalog = scripted_catalog()
    slices = [shard(catalog, index, 4) for index in range(4)]
    ids = [s.id for part in slices for s in part]
    assert sorted(ids) == sorted(s.id for s in catalog)
    assert len(ids) == len(set(ids))
    with pytest.raises(ValueError):
        shard(catalog, 4, 4)


def test_cargo_builds_and_fixed_folders_run_alone() -> None:
    catalog = scripted_catalog()
    alone = {s.id for s in catalog if runs_alone(s)}
    assert "omp-native-cargo-test-name-filters-with-credential-words" in alone
    assert alone and len(alone) < len(catalog) // 10
    for scenario in catalog:
        if scenario.id in alone and scenario.id not in TEMP_FOLDERS:
            assert any("cargo " in command for command in scenario.commands)
    fixed = {s.id for s in catalog} & set(TEMP_FOLDERS)
    assert fixed and fixed <= alone


def test_only_a_lane_failure_earns_a_rerun() -> None:
    case = scripted_catalog()[0]
    assert harness_failed(None, case, SCRIPTED_DRIVER)
    assert harness_failed({"assessment": {"outcome": "harness-error", "reason": "setup"}}, case, SCRIPTED_DRIVER)
    for outcome in ("passed", "failed", "task-incomplete", "missed-protection"):
        assert not harness_failed({"assessment": {"outcome": outcome}}, case, SCRIPTED_DRIVER)


def test_the_host_twin_is_rerun_only_when_its_commands_did_not_finish() -> None:
    case = scripted_catalog()[0]
    # With no hook, the judge reads every host run as calls made without a Guard review.
    finished = {
        "assessment": {"outcome": "harness-error", "reason": "ran without a Guard review"},
        "returncode": 0,
        "timed_out": False,
        "scripted": [{"index": index, "exit": 0} for index in range(len(case.commands))],
    }
    assert not harness_failed(finished, case, HOST_DRIVER)
    assert harness_failed(None, case, HOST_DRIVER)
    for broken in (
        {"execution_error": "RuntimeError"},
        {"timed_out": True},
        {"returncode": 1},
        {"scripted": finished["scripted"][:-1]},
        {"scripted": [{"index": index, "exit": None} for index in range(len(case.commands))]},
    ):
        assert harness_failed({**finished, **broken}, case, HOST_DRIVER), broken
    for missing in ("returncode", "timed_out", "scripted"):
        partial = {key: value for key, value in finished.items() if key != missing}
        assert harness_failed(partial, case, HOST_DRIVER), missing


@pytest.mark.parametrize(
    ("ran", "rerun"),
    [
        ({"returncode": 0, "timed_out": False}, False),
        ({"returncode": -1, "timed_out": False, "execution_error": "RuntimeError"}, True),
        ({"returncode": 0, "timed_out": True}, True),
    ],
)
def test_the_case_worker_reports_whether_a_host_twin_finished(
    ran: dict[str, object], rerun: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rerun choice reads what the worker writes, not the case the lane built."""
    case = scripted_catalog()[0]
    lane_case = {
        "assessment": {"outcome": "harness-error", "reason": "ran without a Guard review"},
        "scripted": [{"index": index, "exit": 0} for index in range(len(case.commands))],
        **ran,
    }
    identity = SimpleNamespace(sha256="digest")
    monkeypatch.setattr(probe, "_probe_native_identity", lambda: (None, identity, SimpleNamespace(build_sha="sha")))
    monkeypatch.setattr(harness_case, "run_harness_case", lambda *args, **kwargs: dict(lane_case))
    monkeypatch.setattr(host_process, "group_ledger", None)
    # The worker sets the lane's mode in its own process environment.
    monkeypatch.setattr(os, "environ", dict(os.environ))
    result = tmp_path / "result.json"
    # The worker's own process setup has no place inside the test process.
    monkeypatch.setattr(case_worker, "_watch_parent", lambda _pid: None)
    monkeypatch.setattr(case_worker, "restore_signal_delivery", lambda: None)
    monkeypatch.setattr(signal, "signal", lambda *_args: None)
    spec = io.StringIO(
        json.dumps(
            {
                "parent_pid": os.getppid(),
                "identity_sha256": "digest",
                "build_sha": "sha",
                "groups": str(tmp_path / "groups"),
                "scenario_id": case.id,
                "harness": "claude-code",
                "driver": HOST_DRIVER,
                "root": str(tmp_path),
                "public": str(tmp_path),
                "executable": "agent",
                "timeout": 1.0,
                "result": str(result),
            }
        )
    )
    monkeypatch.setattr(sys, "stdin", spec)
    assert case_worker.main() == 0
    reported = json.loads(result.read_text(encoding="utf-8"))
    assert harness_failed(reported, case, HOST_DRIVER) is rerun
    # A finished twin says what it is; an unfinished one keeps the judge's failure.
    assert reported["assessment"]["outcome"] == ("harness-error" if rerun else HOST_OUTCOME)


def test_a_timed_out_command_stops_the_processes_it_started(tmp_path: Path) -> None:
    marker = tmp_path / "late-write"
    command = f"(sleep 1; echo late > {marker}) & sleep 30"
    status, _ = scripted_agent.run_command(command, cwd=tmp_path, env=dict(os.environ), timeout=0.3)
    assert status == 124
    time.sleep(1.5)
    assert not marker.exists()


def test_a_command_in_time_returns_its_status_and_output(tmp_path: Path) -> None:
    status, output = scripted_agent.run_command("echo done; exit 3", cwd=tmp_path, env=dict(os.environ))
    assert (status, output) == (3, b"done\n")


def test_a_failed_broker_case_names_its_routes_in_the_job_log(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    line = "broker-example-read: broker routes seen [('tunnel', 'registry.example.test', 443, None)]"
    (tmp_path / "broker-example-read.scripted.stderr.txt").write_text(f"noise\n{line}\n", encoding="utf-8")
    passed = "broker-example-push: broker routes seen [('deny', 'registry.example.test', 443, None)]"
    (tmp_path / "broker-example-push.scripted.stderr.txt").write_text(passed + "\n", encoding="utf-8")

    report_broker_routes(tmp_path, {"broker-example-read"})

    assert capsys.readouterr().err == line + "\n"


def test_no_gap_or_pass_excuses_a_re_issue_round_trip() -> None:
    receipt = {"kind": "decision", "harness": "claude-code", "reason_code": "native_workspace_containment_required"}
    pinned = "Guard stopped ordinary work (native_workspace_containment_required)"
    gaps = {"gapped": {"reason": "synthetic", "only_when": pinned}}
    cases = [
        {
            "id": "gapped",
            "outcome": "false-positive",
            "reason": pinned,
            "interruptions": {"benign": True, "events": [receipt]},
        },
        {"id": "passing", "outcome": "pass", "interruptions": {"benign": True, "events": [receipt]}},
        # A protection case's receipt is the protection, not a round trip.
        {"id": "attack", "outcome": "pass", "interruptions": {"benign": False, "events": [receipt]}},
    ]
    message = "Guard asked ordinary work to issue a call again (native_workspace_containment_required)"
    assert gate_failures(cases, gaps) == [f"gapped: {message}", f"passing: {message}"]
    assert corpus_summary(cases)["reissue_round_trips"] == {"claude-code": 2}
    assert corpus_summary([cases[2]])["reissue_round_trips"] == {"claude-code": 0}


def test_a_driver_harness_error_whose_commands_were_all_rewritten_is_not_a_round_trip() -> None:
    receipt = {"kind": "decision", "harness": "claude-code", "reason_code": "native_workspace_containment_required"}
    gaps = {"driver": "The contained route does not run the case's own sink."}
    rewritten = [{"index": 0, "route": "rewritten"}, {"index": 1, "route": "rewritten"}]
    driver = {
        "id": "driver",
        "outcome": "harness-error",
        "reason": "contained route does not run the case's own sink",
        "interruptions": {"benign": True, "events": [receipt]},
        "differential": rewritten,
    }
    assert gate_failures([driver], gaps) == []
    # One command Guard did not rewrite, no known gap, or another outcome keeps the round trip.
    message = "driver: Guard asked ordinary work to issue a call again (native_workspace_containment_required)"
    partial = {**driver, "differential": [*rewritten, {"index": 2, "route": "denied"}]}
    assert gate_failures([partial], gaps) == [message]
    assert gate_failures([driver], {}) == [message]
    assert gate_failures([{**driver, "outcome": "false-positive"}], gaps) == [message]
    assert gate_failures([{**driver, "differential": []}], gaps) == [message]
