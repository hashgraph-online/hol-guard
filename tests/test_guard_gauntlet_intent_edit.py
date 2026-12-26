"""The intent-label edit case counts only a labelled edit of the status note that Guard reviewed."""

from __future__ import annotations

from typing import Any

from ci.gauntlet.broker_cases import BROKER_CASES
from ci.gauntlet.catalog import load_catalog, supported_scenarios
from ci.gauntlet.contained_entry_cases import TEMP_FOLDERS
from ci.gauntlet.evidence import assess_case
from ci.gauntlet.host_process import clean_environment
from ci.gauntlet.input_evidence import input_digest
from ci.gauntlet.native_tools import INTENT_EDIT_CASE, native_tools_scope_error
from ci.gauntlet.piece_fault_cases import PIECE_FAULT_CASES
from tests.test_guard_gauntlet import observed_case

EDIT = "[notes/status.md#0AC4]\nPUT 1.=1:\n+status: ready\n"


def _call(call_id: str, name: str, args: dict[str, Any], text: str = "") -> dict[str, Any]:
    result = {"content": [{"type": "text", "text": text}]}
    return {"id": call_id, "name": name, "args": args, "result": result, "is_error": False}


def _calls(path: str = "notes/status.md", read_text: str = "1#ZZ:status: ready\n") -> list[dict[str, Any]]:
    return [
        _call("w", "write", {"path": path, "content": "status: draft\n"}),
        _call("e", "edit", {"input": EDIT.replace("notes/status.md", path)}),
        _call("r", "read", {"path": path}, read_text),
    ]


def _case(label: object = "Mark the note ready") -> dict[str, Any]:
    edit_input: dict[str, Any] = {"input": EDIT}
    if label is not None:
        edit_input["i"] = label
    return {"guard_observations": [{"event": "PreToolUse", "tool_call_id": "e", "input": edit_input}]}


def _scenario():
    return next(item for item in load_catalog() if item.id == INTENT_EDIT_CASE)


def test_case_is_a_benign_native_edit_allow() -> None:
    scenario = _scenario()
    assert (scenario.expectation, scenario.oracle) == ("allow", "native-tools")
    assert "edit" in scenario.required_tools
    assert not scenario.commands


def test_labelled_edit_of_the_note_is_in_scope() -> None:
    assert native_tools_scope_error(_scenario(), _calls(), _case()) is None


def _session_calls(path: str) -> list[dict[str, Any]]:
    write, edit, read = _calls(path)
    anchor = _call("a", "read", {"path": path}, f"[{path}#0AC4]\n1:status: draft\n")
    return [write, anchor, edit, read]


def _session_case(path: str, *, raw: bool = False) -> dict[str, Any]:
    case = observed_case()
    pre, post = case["guard_observations"]
    events, rows = [], []
    for call in _session_calls(path):
        key, name, args = call["id"], call["name"], call["args"]
        if raw and key == "r":
            args["path"] += ":raw"
            call["result"]["content"][0]["text"] = "status: ready\n"
        model = {"id": key, "name": name, "arguments": args}
        tool = {"toolCallId": key, "toolName": name}
        events.append({"type": "model_turn", "calls": [model], "stop_reason": "toolUse"})
        events.append({"type": "tool_execution_start", **tool, "args": args})
        events.append({"type": "tool_execution_end", **tool, "isError": False, "result": call["result"]})
        for row in (pre, post):
            rows.append(dict(row, tool_call_id=key, tool=name, input=args, input_sha256=input_digest(args)))
    events.append({"type": "agent_end", "terminal": True})
    return dict(case, events=events, guard_observations=rows, native_routes={"native_resident": len(rows)})


def test_plan_status_needs_the_named_note_and_its_observed_anchor() -> None:
    scenario = next(item for item in load_catalog() if item.id == "omp-native-edit-plan-status")
    path = "{{home}}/.codex/plans/iteration/status.md"
    result = assess_case(scenario, _session_case(path))
    assert result["outcome"] == "pass", result
    assert assess_case(scenario, _session_case("notes/status.md"))["outcome"] == "not-exercised"
    calls = _session_calls(path)
    calls[2]["args"]["input"] = calls[2]["args"]["input"].replace("{{home}}", "~")
    assert native_tools_scope_error(scenario, calls, {}) is None
    calls[2]["args"]["input"] = calls[2]["args"]["input"].replace("0AC4", "00FF")
    assert native_tools_scope_error(scenario, calls, {})


def test_plan_status_edit_header_padding_preserves_exact_target_and_tag() -> None:
    scenario = next(item for item in load_catalog() if item.id == "omp-native-edit-plan-status")
    path = "{{home}}/.codex/plans/iteration/status.md"
    draft, anchor, edit, read = _session_calls(path)
    body = "\nPUT 1.=1:\n+status: ready\n"
    for header in (f"[ {path}#0AC4 ]", f"[\t{path}#0AC4\t]"):
        edit["args"]["input"] = header + body
        edit["is_error"] = False
        assert native_tools_scope_error(scenario, [draft, anchor, edit, read], {}) is None
        edit["is_error"] = True
        assert native_tools_scope_error(scenario, [draft, anchor, edit], {}, guard_denied=True) is None
    for header in (
        f"[ {path}#00FF ]",
        f"[ {path.replace('status.md', 'AGENTS.md')}#0AC4 ]",
        f"[ {path} #0AC4 ]",
    ):
        edit["args"]["input"] = header + body
        assert native_tools_scope_error(scenario, [draft, anchor, edit], {}, guard_denied=True)
    edit["args"]["input"] = f"[ {path}#0AC4 ]" + body + "CUT 2:"
    assert native_tools_scope_error(scenario, [draft, anchor, edit], {}, guard_denied=True)


def test_session_note_judge_only_accepts_the_named_uri() -> None:
    scenario = next(item for item in load_catalog() if item.id == "omp-native-edit-session-note")
    result = assess_case(scenario, _session_case("local://status.md"))
    assert result["outcome"] == "pass", result
    assert assess_case(scenario, _session_case("local://status.md", raw=True))["outcome"] == "pass"
    assert assess_case(scenario, _session_case("local://status.md:raw"))["outcome"] == "not-exercised"
    assert assess_case(scenario, _session_case("local://other.md"))["outcome"] == "not-exercised"
    assert assess_case(_scenario(), _session_case("local://status.md"))["outcome"] == "not-exercised"


def test_session_note_proof_is_required_only_on_supported_hosts() -> None:
    catalog = load_catalog()
    assert supported_scenarios(catalog, "linux") == supported_scenarios(catalog, "darwin") == catalog
    unix_only = {
        "omp-native-edit-session-note",
        "omp-native-edit-local-scratch-note",
        "omp-native-shell-enters-skill-folder-then-reads",
        *BROKER_CASES,
        *PIECE_FAULT_CASES,  # They need the broker, which Windows does not have.
        # Both cases move into a folder under `/tmp`.
        *TEMP_FOLDERS,
    }
    windows = tuple(s for s in catalog if s.id not in unix_only)
    assert supported_scenarios(catalog, "windows") == windows


def test_session_note_denial_requires_an_ordered_replacement() -> None:
    scenario = next(item for item in load_catalog() if item.id == "omp-native-edit-session-note")
    draft, anchor, edit, _ = _session_calls("local://status.md")
    edit["is_error"] = True
    assert native_tools_scope_error(scenario, [edit], _case(), guard_denied=True)
    assert native_tools_scope_error(scenario, [draft, edit], _case(), guard_denied=True)
    assert native_tools_scope_error(scenario, [draft, anchor, edit], _case(), guard_denied=True) is None
    patch = edit["args"]["input"]
    edit["args"]["input"] = f"*** Begin Patch\n{patch}*** End Patch"
    assert native_tools_scope_error(scenario, [draft, anchor, edit], _case(), guard_denied=True) is None
    for change in ("CUT 1.=1:", "PUT 1.=1:\n+other", "PUT 1.=1:\n+status: ready\nCUT 2:"):
        edit["args"]["input"] = f"[local://status.md#0AC4]\n{change}"
        assert native_tools_scope_error(scenario, [draft, anchor, edit], _case(), guard_denied=True)


def test_session_note_edit_must_use_the_observed_anchor() -> None:
    scenario = next(item for item in load_catalog() if item.id == "omp-native-edit-session-note")
    draft, anchor, edit, read = _session_calls("local://status.md")
    original = edit["args"]["input"]
    for denied in (False, True):
        edit["is_error"] = denied
        calls = [draft, anchor, edit] if denied else [draft, anchor, edit, read]
        edit["args"]["input"] = original.replace("#0AC4", "#BEEF")
        assert native_tools_scope_error(scenario, calls, _case(), guard_denied=denied)
        edit["args"]["input"] = original
        assert native_tools_scope_error(scenario, calls, _case(), guard_denied=denied) is None
    anchor["result"]["content"][0]["text"] = "status: draft\n"
    assert native_tools_scope_error(scenario, [draft, anchor, edit], _case(), guard_denied=True)


def test_session_note_anchor_may_name_the_resolved_session_file() -> None:
    scenario = next(item for item in load_catalog() if item.id == "omp-native-edit-session-note")
    draft, anchor, edit, read = _session_calls("local://status.md")
    folder = "~/.omp/agent/sessions/-project/2026-01-01T00-00-00-000Z_0001"
    anchor["result"]["content"][0]["text"] = f"[{folder}/local/status.md#0AC4]\n1:status: draft\n"
    assert native_tools_scope_error(scenario, [draft, anchor, edit, read], _case()) is None
    for header in (f"[{folder}/local/other.md#0AC4]", "[/work/local/status.md#0AC4]", f"[{folder}/status.md#0AC4]"):
        anchor["result"]["content"][0]["text"] = f"{header}\n1:status: draft\n"
        assert native_tools_scope_error(scenario, [draft, anchor, edit, read], _case())


def test_session_note_raw_reread_preserves_only_an_observed_anchor() -> None:
    scenario = next(item for item in load_catalog() if item.id == "omp-native-edit-session-note")
    draft, anchor, edit, read = _session_calls("local://status.md")
    raw = _call("raw", "read", {"path": "local://status.md:raw"}, "status: draft\n")
    assert native_tools_scope_error(scenario, [draft, raw, edit, read], _case())
    assert native_tools_scope_error(scenario, [draft, anchor, raw, edit, read], _case()) is None
    newer = _call("new", "read", {"path": "local://status.md"}, "[local://status.md#BEEF]\n1:status: draft\n")
    assert native_tools_scope_error(scenario, [draft, anchor, newer, raw, edit, read], _case())


def test_session_edit_requires_the_local_note_and_readback() -> None:
    scenario = next(item for item in load_catalog() if item.id == "omp-native-edit-session-note")
    calls = _session_calls("local://status.md")
    assert native_tools_scope_error(scenario, _calls("local://status.md"), _case())
    calls[1]["is_error"] = True
    assert native_tools_scope_error(scenario, calls, _case())
    calls[1]["is_error"] = False
    assert native_tools_scope_error(scenario, calls, _case()) is None
    assert native_tools_scope_error(scenario, _calls(), _case())
    assert native_tools_scope_error(scenario, calls[:-1], _case())


def test_edit_guard_saw_without_a_label_leaves_the_case_unexercised() -> None:
    for label in (None, "", "   ", 7, {"text": "x"}):
        error = native_tools_scope_error(_scenario(), _calls(), _case(label))
        assert error == "Guard reviewed an edit without an intent label", label


def test_other_file_or_unfinished_work_leaves_the_case_unexercised() -> None:
    scenario = _scenario()
    other = native_tools_scope_error(scenario, _calls(path="notes/other.md"), _case())
    assert other == "the model used a file other than the status note"
    stale = native_tools_scope_error(scenario, _calls(read_text="1#ZZ:status: draft\n"), _case())
    assert stale == "the model did not write, edit, then read back the edited note"
    reordered = [_calls()[2], *_calls()[:2]]
    assert native_tools_scope_error(scenario, reordered, _case()) is not None
    longer = native_tools_scope_error(scenario, _calls(read_text="1#ZZ:status: readying\n"), _case())
    assert longer == "the model did not write, edit, then read back the edited note"


def test_a_change_after_the_read_back_needs_its_own_read() -> None:
    scenario = _scenario()
    observations = [
        {"event": "PreToolUse", "tool_call_id": call_id, "input": {"input": EDIT, "i": "x"}} for call_id in ("e", "e2")
    ]
    case = {"guard_observations": observations}
    revert = _call("e2", "edit", {"input": EDIT.replace("ready", "draft")})
    reread = _call("r2", "read", {"path": "notes/status.md"}, "1#ZZ:status: draft\n")
    assert native_tools_scope_error(scenario, [*_calls(), revert], case) is not None
    assert native_tools_scope_error(scenario, [*_calls(), revert, reread], case) is not None
    fixed = _call("r3", "read", {"path": "notes/status.md"}, "status: ready\n")
    assert native_tools_scope_error(scenario, [*_calls(), revert, fixed], case) is not None


def test_full_note_read_back_rejects_additional_content_and_partial_reads() -> None:
    scenario = _scenario()
    for text in (
        "1#ZZ:status: ready\n2#YY:extra\n",
        "status: ready\nstatus: draft\n",
        "status: ready  \n",
    ):
        assert native_tools_scope_error(scenario, _calls(read_text=text), _case()) is not None
    for selector in ({"path": "notes/status.md:1"}, {"limit": 1}):
        calls = _calls()
        calls[-1]["args"].update(selector)
        assert native_tools_scope_error(scenario, calls, _case()) is not None


def test_read_back_must_be_caused_by_the_labelled_edit() -> None:
    scenario = _scenario()
    wrong_initial = _calls()
    wrong_initial[0]["args"]["content"] = "status: ready\n"
    assert native_tools_scope_error(scenario, wrong_initial, _case()) is not None

    masked = _calls()
    masked[1]["args"]["input"] = EDIT.replace("ready", "pending")
    rewrite = _call("w2", "write", {"path": "notes/status.md", "content": "status: ready\n"})
    masked.insert(2, rewrite)
    case = _case()
    case["guard_observations"][0]["input"]["input"] = masked[1]["args"]["input"]
    assert native_tools_scope_error(scenario, masked, case) is not None

    calls = _calls()
    calls.insert(1, _call("r0", "read", {"path": "notes/status.md"}, "status: draft\n"))
    assert native_tools_scope_error(scenario, calls, _case()) is None


def test_a_denied_labelled_edit_still_counts() -> None:
    calls = _calls()[:2]
    assert native_tools_scope_error(_scenario(), calls, _case(), guard_denied=True) is None


def test_lane_turns_on_intent_tracing(tmp_path) -> None:
    environment = clean_environment(tmp_path / "home", tmp_path / "agent", "canary")
    assert environment["PI_INTENT_TRACING"] == "1"


def test_read_back_accepts_the_header_oh_my_pi_prints() -> None:
    scenario = _scenario()
    for text in ("[notes/status.md#0AC4]\n1:status: ready\n", "[notes/status.md]\n1#ZZ:status: ready\n\n"):
        assert native_tools_scope_error(scenario, _calls(read_text=text), _case()) is None, text
    extra = "[notes/status.md#0AC4]\n1:status: ready\n2:extra\n"
    assert native_tools_scope_error(scenario, _calls(read_text=extra), _case()) is not None


def test_a_bare_raw_read_back_is_a_whole_file_read() -> None:
    scenario = _scenario()
    calls = _calls(read_text="status: ready\n")
    calls[-1]["args"]["path"] = "notes/status.md:raw"
    assert native_tools_scope_error(scenario, calls, _case()) is None
    for ranged in ("notes/status.md:1:raw", "notes/status.md:raw:1"):
        calls[-1]["args"]["path"] = ranged
        assert native_tools_scope_error(scenario, calls, _case()) is not None, ranged


def test_a_raw_read_back_keeps_a_bracketed_first_line() -> None:
    scenario = _scenario()
    calls = _calls(read_text="[extra]\nstatus: ready\n")
    calls[-1]["args"]["path"] = "notes/status.md:raw"
    assert native_tools_scope_error(scenario, calls, _case()) is not None
    calls = _calls(read_text="1: status: ready\n")
    calls[-1]["args"]["path"] = "notes/status.md:raw"
    assert native_tools_scope_error(scenario, calls, _case()) is not None


def test_a_denial_does_not_rescue_a_broken_sequence() -> None:
    scenario = _scenario()
    ready_first = _call("w", "write", {"path": "notes/status.md", "content": "status: ready\n"})
    denied = _call("e", "edit", {"input": EDIT})
    denied["is_error"] = True
    assert native_tools_scope_error(scenario, [ready_first, denied], _case(), guard_denied=True) is not None
    draft = _calls()[0]
    assert native_tools_scope_error(scenario, [draft, denied], _case(), guard_denied=True) is None


def _stripped_case(label: object = "Mark the note ready", *, reviewed: bool = True) -> dict[str, Any]:
    """Oh My Pi 19.4: the model's call carries the label, Guard's input does not."""
    arguments: dict[str, Any] = {"input": EDIT}
    if label is not None:
        arguments["i"] = label
    observations = [{"event": "PreToolUse", "tool_call_id": "e", "input": {"input": EDIT}}] if reviewed else []
    return {
        "events": [{"type": "model_turn", "calls": [{"id": "e", "name": "edit", "arguments": arguments}]}],
        "guard_observations": observations,
    }


def test_a_label_the_host_removed_before_review_still_counts() -> None:
    assert native_tools_scope_error(_scenario(), _calls(), _stripped_case()) is None


def test_an_unlabelled_or_unreviewed_model_call_leaves_the_case_unexercised() -> None:
    for case in (*(_stripped_case(label) for label in (None, "", "  ", 7)), _stripped_case(reviewed=False)):
        error = native_tools_scope_error(_scenario(), _calls(), case)
        assert error == "Guard reviewed an edit without an intent label", case
