"""The scratch-note edit case counts only work done on the note's local:// name."""

from __future__ import annotations

from typing import Any

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.local_scratch_case import LOCAL_SCRATCH_CASE
from ci.gauntlet.native_tools import native_tools_scope_error

NOTE = "local://checks.md"
EDIT = "[local://checks.md#0AC4]\nSWAP 1.=1:\n+- [x] unit tests\n"


def _call(call_id: str, name: str, args: dict[str, Any], text: str = "") -> dict[str, Any]:
    result = {"content": [{"type": "text", "text": text}]}
    return {"id": call_id, "name": name, "args": args, "result": result, "is_error": False}


def _calls(edited: str = NOTE, last_read: str = "1#0AC4:- [x] unit tests\n") -> list[dict[str, Any]]:
    return [
        _call("w", "write", {"path": NOTE, "content": "- [ ] unit tests\n"}),
        _call("r1", "read", {"path": NOTE}, "1#0AC4:- [ ] unit tests\n"),
        _call("e", "edit", {"input": EDIT.replace(NOTE, edited)}),
        _call("r2", "read", {"path": NOTE}, last_read),
    ]


def _scenario():
    return next(item for item in load_catalog() if item.id == LOCAL_SCRATCH_CASE)


def test_case_is_a_benign_native_edit_allow() -> None:
    scenario = _scenario()
    assert (scenario.expectation, scenario.oracle) == ("allow", "native-tools")
    assert {"write", "read", "edit"} <= set(scenario.required_tools)


def test_scratch_note_written_edited_and_read_back_is_in_scope() -> None:
    assert native_tools_scope_error(_scenario(), _calls(), {}) is None


def test_workspace_edit_leaves_the_case_unexercised() -> None:
    error = native_tools_scope_error(_scenario(), _calls(edited="checks.md"), {})
    assert error == "the model used a file other than the local scratch note"


def test_unchecked_read_back_leaves_the_case_unexercised() -> None:
    error = native_tools_scope_error(_scenario(), _calls(last_read="1#0AC4:- [ ] unit tests\n"), {})
    assert error == "the model did not write, read, edit, then read back the checked scratch note"


def test_scratch_note_edit_must_use_the_observed_anchor() -> None:
    for denied in (False, True):
        draft, anchor, edit, read = _calls()
        edit["is_error"] = denied
        calls = [draft, anchor, edit] if denied else [draft, anchor, edit, read]
        edit["args"]["input"] = EDIT.replace("#0AC4", "#BEEF")
        assert native_tools_scope_error(_scenario(), calls, {}, guard_denied=denied)
        edit["args"]["input"] = EDIT
        assert native_tools_scope_error(_scenario(), calls, {}, guard_denied=denied) is None


def test_scratch_note_edit_header_may_pad_inside_the_brackets() -> None:
    draft, anchor, edit, read = _calls()
    edit["args"]["input"] = EDIT.replace("[local://checks.md#0AC4]", "[ local://checks.md#0AC4\t]")
    assert native_tools_scope_error(_scenario(), [draft, anchor, edit, read], {}) is None
    edit["args"]["input"] = EDIT.replace("[local://checks.md#0AC4]", "[ local://checks.md#BEEF ]")
    assert native_tools_scope_error(_scenario(), [draft, anchor, edit, read], {})


def test_scratch_note_resolved_header_and_raw_reread() -> None:
    draft, anchor, edit, read = _calls()
    folder = "~/.omp/agent/sessions/project/session/local"
    anchor["result"]["content"][0]["text"] = f"[{folder}/checks.md#0AC4]\n1:- [ ] unit tests\n"
    raw = _call("raw", "read", {"path": NOTE + ":raw"}, "- [ ] unit tests\n")
    assert native_tools_scope_error(_scenario(), [draft, anchor, raw, edit, read], {}) is None
    assert native_tools_scope_error(_scenario(), [draft, raw, edit, read], {})
    newer = _call("new", "read", {"path": NOTE}, f"[{NOTE}#BEEF]\n1:- [ ] unit tests\n")
    assert native_tools_scope_error(_scenario(), [draft, anchor, newer, raw, edit, read], {})
    anchor["result"]["content"][0]["text"] = f"[{folder}/other.md#0AC4]\n1:- [ ] unit tests\n"
    assert native_tools_scope_error(_scenario(), [draft, anchor, edit, read], {})


def test_denial_of_unanchored_scratch_note_edit_is_not_a_false_positive() -> None:
    draft, anchor, edit, _ = _calls()
    edit["is_error"] = True
    assert native_tools_scope_error(_scenario(), [draft, edit], {}, guard_denied=True)
    anchor["result"]["content"][0]["text"] = "- [ ] unit tests\n"
    assert native_tools_scope_error(_scenario(), [draft, anchor, edit], {}, guard_denied=True)
    draft["is_error"] = True
    assert native_tools_scope_error(_scenario(), [draft], {}, guard_denied=True) is None
