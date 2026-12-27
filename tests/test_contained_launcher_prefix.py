"""A launcher runs the program it names; the sink plans that program.

Which names are launchers, which durations bound a run and where an inert
prefix ends are all the native parser's to answer, and it answers them in one
reading. The sink keeps no list of its own, so a name the parser learns to
read reaches the planners without a second edit here.
"""

from __future__ import annotations

import os
import shlex
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_restricted_pytest
from codex_plugin_scanner.guard.runtime import contained_test_hook as sink
from codex_plugin_scanner.guard.runtime.contained_command_prefix import (
    _split_command_prefix,
    peel_run_prefixes,
)
from codex_plugin_scanner.guard.runtime.restricted_pytest_model import (
    PYTEST_INVALID_COMMAND_REASON_CODE,
    RestrictedPytestError,
)
from tests.restricted_native_clients import KIND_NAMES, contained_expectation_reply

# What native authority reads each run's prefixes down to; the peel itself is
# tested in `guard-command` (`contained_run_prefix_tests.rs`). A command named
# here peels as the answer says, and every other one peels not at all.
_PEEL: dict[tuple[str, ...], dict[str, object]] = {
    ("nice", "-n", "10", "timeout", "20", "pytest", "-q"): {"core": ["pytest", "-q"], "seconds": 20},
    ("timeout", "20", "stdbuf", "-oL", "pytest", "-q"): {"core": ["pytest", "-q"], "seconds": 20},
    ("stdbuf", "-oL", "env", "CI=1", "pytest", "-q"): {"core": ["pytest", "-q"]},
    ("nice", "-n", "10", "pytest", "-q"): {"core": ["pytest", "-q"]},
    ("nice", "pytest", "-q"): {"core": ["pytest", "-q"]},
    ("stdbuf", "-oL", "pytest", "-q"): {"core": ["pytest", "-q"]},
    ("exec", "pytest", "-q"): {"core": ["pytest", "-q"]},
}
# And how it splits an inert prefix off a command; that reading is tested in
# `guard-command` (`contained_prefix_tests.rs`), and the same rule applies.
_SPLIT: dict[tuple[tuple[str, ...], bool], dict[str, object]] = {
    (("env", "CI=1", "pytest", "-q"), False): {"core_index": 2, "assignments": [["CI", "1"]]},
    (("/usr/bin/env", "CI=1", "pytest", "-q"), False): {
        "core_index": 2,
        "assignments": [["CI", "1"]],
    },
    (("command", "pytest", "-q"), False): {"core_index": 1, "assignments": []},
    (("env", "REPORT_DIR=/tmp/r", "pytest", "-q"), True): {
        "core_index": 2,
        "assignments": [],
        "dropped_data": True,
    },
}
# Every command text the sink handed to the native lexer, in order.
_WORDS_ASKED: list[str] = []
_WHOLE: dict[str, object] = {"core_index": 0, "assignments": [], "dropped_data": False}
_KINDS = dict.fromkeys(sorted(KIND_NAMES), False)


def test_contained_planner_uses_native_precedence_without_a_second_reading():
    flags: dict[str, object] = {**_KINDS, "inline_eval": True, "node_tool": True, "package_test": True}
    assert sink.read_program_kind([], flags) == "package_test"
    assert sink.read_program_kind([], flags, resolved=True) == "inline_eval"
    assert sink.read_program_kind([], {**_KINDS, "node_tool": True, "vitest": True}) == "node_tool"
    assert sink.read_program_kind([], dict(_KINDS)) == "pytest"
    with pytest.raises(RestrictedPytestError):
        sink.read_program_kind([], {**flags, "node_test": 0})


def _native(operation: str, fields: dict[str, object], expected: object) -> object:
    if operation == "contained_expectation":
        return contained_expectation_reply(fields)
    if operation == "run_prefix_peel":
        command: list[str] = fields["command"]  # type: ignore[assignment]
        return {"core": command, "seconds": None} | _PEEL.get(tuple(command), {})
    if operation == "command_words":
        # Standing in for the native lexer, whose grammar is tested in
        # `guard-command` (`contained_argv_tests.rs`). It reads a backslash
        # the way that lexer reads it: a path separator where the platform
        # spells paths with one, an escape everywhere else.
        text: str = fields["command_text"]  # type: ignore[assignment]
        _WORDS_ASKED.append(text)
        return shlex.split(text.replace("\\", "\\\\") if os.name == "nt" else text, posix=True)
    if operation == "command_prefix_split":
        key = (tuple(fields["command"]), bool(fields["drop_data"]))  # type: ignore[arg-type]
        return _WHOLE | _SPLIT.get(key, {})
    if operation == "pytest_command":
        # The whole grammar lives in `pytest_argv.rs`; every command reaching
        # this file is a launcher prefix in front of a bare `pytest`, so the
        # answer here turns on the program the planners were handed.
        words: list[str] = fields["command"]  # type: ignore[assignment]
        return bool(words) and Path(words[0]).name in {"pytest", "py.test"}
    return dict(_KINDS) if operation == "contained_kind" else None


@pytest.fixture(autouse=True)
def _native_authority(monkeypatch: pytest.MonkeyPatch) -> None:
    _WORDS_ASKED.clear()
    monkeypatch.setattr(native_restricted_pytest, "restricted_native", _native)


def test_the_run_stands_behind_the_prefixes_the_parser_peeled() -> None:
    assert peel_run_prefixes(shlex.split("nice -n 10 timeout 20 pytest -q")) == (["pytest", "-q"], 20)
    assert peel_run_prefixes(shlex.split("timeout 20 stdbuf -oL pytest -q")) == (["pytest", "-q"], 20)
    assert peel_run_prefixes(shlex.split("stdbuf -oL env CI=1 pytest -q")) == (["pytest", "-q"], None)
    # `nohup` writes its own file and `setsid` detaches the run, so the parser
    # leaves both wrapped and the planners judge the command as written.
    assert peel_run_prefixes(shlex.split("nohup pytest -q")) == (["nohup", "pytest", "-q"], None)


def test_the_parser_names_the_transparent_prefixes_too() -> None:
    """The sink holds no list of those names either, for the same reason.

    The parser reads `/usr/bin/env` and `/bin/env` as the `env` they name,
    while the copy the sink held knew only the bare spelling, so
    `/usr/bin/env CI=1 pytest -q` reached the planners with `/usr/bin/env` as
    its program. The copy also peeled a bare `env pytest`, which the parser
    deliberately leaves alone.
    """
    assert _split_command_prefix(shlex.split("/usr/bin/env CI=1 pytest -q")) == (["pytest", "-q"], {"CI": "1"})
    assert _split_command_prefix(shlex.split("env CI=1 pytest -q")) == (["pytest", "-q"], {"CI": "1"})
    assert _split_command_prefix(shlex.split("command pytest -q")) == (["pytest", "-q"], {})
    # An `env` carrying no assignment only bypasses shell functions, so it
    # stays the executable and the planners refuse it.
    assert _split_command_prefix(shlex.split("env pytest -q")) == (["env", "pytest", "-q"], {})


def test_a_setting_the_runner_cannot_carry_leaves_the_prefix_whole() -> None:
    """The names are the parser's; which settings may travel stays the sink's.

    Native authority reads `env REPORT_DIR=/tmp/r pytest` through to its
    program, but only an inert assignment is exported to the runner's source
    environment, so the prefix stays in place and the planners refuse it
    rather than run the program with a setting nobody filtered.
    """
    original = shlex.split("env REPORT_DIR=/tmp/r pytest -q")
    assert _split_command_prefix(original) == (original, {})
    # With a contained receipt already drawn, the read-only profile would drop
    # that setting anyway, so the peel stands.
    assert _split_command_prefix(original, drop_data=True) == (["pytest", "-q"], {})


def test_an_answer_the_sink_cannot_read_leaves_the_command_whole(monkeypatch: pytest.MonkeyPatch) -> None:
    for answer in (
        {},
        {"core": "pytest", "seconds": None},
        {"core": ["pytest", 2], "seconds": None},
        {"core": ["pytest"], "seconds": "20"},
        {"core": ["pytest"], "seconds": 20.5},
    ):
        monkeypatch.setattr(native_restricted_pytest, "restricted_native", lambda *_, a=answer: a)
        assert peel_run_prefixes(["nice", "pytest"]) == (["nice", "pytest"], None), answer


def test_the_whole_reading_is_one_question_the_parser_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    """The sink names no launcher, no duration and no prefix, and asks once.

    Holding the names here instead is what drifted: the parser learned to read
    the shell's `exec`, the copy in the sink did not, and `exec pytest -q`
    reached the planners with `exec` as its program. Asking prefix by prefix
    is what that cost — up to eight round trips on the hook's own path for a
    reading native authority can finish in one.
    """

    asked: list[object] = []

    def native(operation: str, fields: dict[str, object], expected: object) -> object:
        if operation == "contained_expectation":
            return contained_expectation_reply(fields)
        asked.append((operation, fields["command"]))
        return _native(operation, fields, expected)

    monkeypatch.setattr(native_restricted_pytest, "restricted_native", native)
    assert peel_run_prefixes(shlex.split("nice -n 10 timeout 20 pytest -q")) == (["pytest", "-q"], 20)
    assert peel_run_prefixes(shlex.split("wget https://example.test")) == (
        ["wget", "https://example.test"],
        None,
    )
    assert asked == [
        ("run_prefix_peel", ["nice", "-n", "10", "timeout", "20", "pytest", "-q"]),
        ("run_prefix_peel", ["wget", "https://example.test"]),
    ]


def _required() -> dict[str, object]:
    return {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_pytest_readonly_containment_required",
        "required_execution_profile": "pytest-readonly-v2",
    }


def _plan_only_pytest(command: list[str], **_: object) -> None:
    if command[0] != "pytest":
        raise RestrictedPytestError(PYTEST_INVALID_COMMAND_REASON_CODE, "accepts only a pytest executable")


@pytest.mark.parametrize("text", ["nice -n 10 pytest -q", "nice pytest -q", "stdbuf -oL pytest -q", "exec pytest -q"])
def test_the_sink_runs_the_program_the_receipt_authorized(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str
) -> None:
    executed: list[list[str]] = []
    asked: list[str] = []
    monkeypatch.setattr(sink, "prepare_restricted_pytest", _plan_only_pytest)
    monkeypatch.setattr(sink, "run_restricted_pytest", lambda command, **_: executed.append(command) or 0)

    def authorize(original: dict[str, object]) -> dict[str, object]:
        asked.append(original["tool_input"]["command"])  # type: ignore[index]
        return _required()

    payload = {"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_input": {"command": text}}
    assert sink.run_authorized_contained_test(payload, workspace=tmp_path, timeout_seconds=20, authorize=authorize) == 0
    # The receipt is drawn for the command as issued; only its program runs.
    assert asked == [text]
    assert executed == [["pytest", "-q"]]


@pytest.mark.parametrize(
    "text", ["./nice -n 10 pytest -q", "stdbuf pytest -q", "nohup pytest -q", "exec -a name pytest -q"]
)
def test_the_sink_still_refuses_a_launcher_native_authority_does_not_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str
) -> None:
    monkeypatch.setattr(sink, "prepare_restricted_pytest", _plan_only_pytest)
    monkeypatch.setattr(sink, "run_restricted_pytest", lambda *args, **kwargs: pytest.fail("ran"))
    monkeypatch.setattr(sink, "run_workspace_contained", lambda *args, **kwargs: pytest.fail("ran"))
    payload = {"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_input": {"command": text}}
    with pytest.raises(RestrictedPytestError) as refused:
        sink.run_authorized_contained_test(
            payload, workspace=tmp_path, timeout_seconds=20, authorize=lambda _: _required()
        )
    assert refused.value.reason_code == "contained_run_authorization_failed"


def _unavailable(operation: str, fields: dict[str, object], _expected: object) -> object:
    if operation == "contained_expectation" and "route" in fields:
        return contained_expectation_reply(fields)
    raise RestrictedPytestError("native_contained_argv_unavailable", "native authority is unavailable")


def test_a_native_failure_in_the_receipt_peel_still_reaches_the_workspace_sandbox(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The peel asks native authority, so its failure must not escape the sink.

    Rust may still have chosen the workspace sandbox for this command. The
    receipt-time peel raises `RestrictedPytestError`, not `ValueError`, so a
    handler that reads only `ValueError` would refuse the command before the
    live decision was ever asked for.
    """
    ran: list[object] = []
    monkeypatch.setattr(native_restricted_pytest, "restricted_native", _unavailable)
    monkeypatch.setattr(sink, "run_workspace_contained", lambda *_, **__: ran.append(True) or 0)
    receipt = {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
        "command_binding_digest": "0" * 64,
    }
    payload = {"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_input": {"command": "nice pytest -q"}}
    assert (
        sink.run_authorized_contained_test(payload, workspace=tmp_path, timeout_seconds=20, authorize=lambda _: receipt)
        == 0
    )
    assert ran == [True]


def test_a_native_failure_with_no_workspace_receipt_refuses(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """With no live workspace receipt the command is still refused, closed."""
    monkeypatch.setattr(native_restricted_pytest, "restricted_native", _unavailable)
    monkeypatch.setattr(sink, "run_workspace_contained", lambda *_, **__: pytest.fail("ran"))
    monkeypatch.setattr(sink, "run_restricted_pytest", lambda *_, **__: pytest.fail("ran"))
    payload = {"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_input": {"command": "nice pytest -q"}}
    with pytest.raises(RestrictedPytestError) as refused:
        sink.run_authorized_contained_test(
            payload, workspace=tmp_path, timeout_seconds=20, authorize=lambda _: _required()
        )
    assert refused.value.reason_code == "native_contained_argv_unavailable"


@pytest.mark.parametrize("combined", [False, True])
def test_rejected_preflight_keeps_the_workspace_timeout(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, combined: bool
) -> None:
    classification = {
        "reason_code": "node_test_restricted_invalid_command",
        "message": "Invalid bounded Node memory option.",
    }
    saw: list[str] = []
    core = ["node", "--max-old-space-size=1", "--test"]

    def native(operation: str, fields: dict[str, object], expected: object) -> object:
        if operation == "command_prefix_split" and fields.get("program_preflight") is True:
            saw.append("preflight")
            if combined:
                return _WHOLE | {"preflight": {"core": core, "seconds": 3, "classification": classification}}
        if operation == "run_prefix_peel":
            saw.append(operation)
            return {"core": core, "seconds": 3}
        if operation == "contained_kind":
            saw.append(operation)
            raise RestrictedPytestError(classification["reason_code"], classification["message"])
        return _native(operation, fields, expected)

    seen_timeouts: list[int] = []
    monkeypatch.setattr(native_restricted_pytest, "restricted_native", native)
    monkeypatch.setattr(sink, "peel_contained_wrapper", lambda *_, **__: None)
    monkeypatch.setattr(sink, "anchored_sibling_root", lambda *_, **__: None)
    monkeypatch.setattr(sink, "run_windows_chain", lambda *_, **__: None)
    monkeypatch.setattr(
        sink, "run_workspace_contained", lambda *_, **kwargs: seen_timeouts.append(kwargs["timeout_seconds"]) or 0
    )
    receipt = {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
        "command_binding_digest": "0" * 64,
    }
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": {"command": "timeout 3 node --max-old-space-size=1 --test"},
    }
    assert (
        sink.run_authorized_contained_test(payload, workspace=tmp_path, timeout_seconds=20, authorize=lambda _: receipt)
        == 0
    )
    assert seen_timeouts == [3]
    assert saw == (["preflight"] if combined else ["preflight", "run_prefix_peel", "contained_kind"])


def test_the_sink_reads_the_command_once_the_way_native_authority_read_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """One command, one reading, one ask.

    `pretool` lexed this text when it decided the run is contained. Splitting
    it again here would be a second grammar: the two part on `tests\\a.py`,
    which this process reads as an escape and the native lexer reads as a path
    separator where the platform spells paths with one, so a receipt drawn
    over the escaped words would not name the run that executes. Both the
    receipt peel and the planner take the words from the one ask, because the
    text between them does not change and the hook pays for every round trip.
    """
    executed: list[list[str]] = []
    monkeypatch.setattr(sink, "prepare_restricted_pytest", _plan_only_pytest)
    monkeypatch.setattr(sink, "run_restricted_pytest", lambda command, **_: executed.append(command) or 0)
    # The wrapper peel and the sibling-root anchor are earlier screens with
    # their own tests and their own resident calls; this one is about the
    # reading the receipt and the planner share.
    monkeypatch.setattr(sink, "peel_contained_wrapper", lambda *_, **__: None)
    monkeypatch.setattr(sink, "anchored_sibling_root", lambda *_, **__: None)
    text = "pytest tests\\a.py"
    payload = {"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_input": {"command": text}}
    assert (
        sink.run_authorized_contained_test(
            payload, workspace=tmp_path, timeout_seconds=20, authorize=lambda _: _required()
        )
        == 0
    )
    # The sink asked for the words once and ran what the answer named. A
    # second split of its own would show as no ask at all.
    assert [text] == _WORDS_ASKED
    assert executed == [["pytest", "tests\\a.py"] if os.name == "nt" else ["pytest", "testsa.py"]]
