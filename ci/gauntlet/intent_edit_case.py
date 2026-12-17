"""The edit case that carries Oh My Pi's intent label.

Oh My Pi's TUI adds an ``i`` intent string to every tool call, and the lane
turns that on with ``PI_INTENT_TRACING``. The edit proof once required
``input`` to be the only key, so a labelled edit fell to review while every
unlabelled edit passed. The case therefore counts a run only when Guard's own
PreToolUse record of each edit carried the label, and the work was the one the
prompt names: write the note, edit it, then read back the edited text.
From Oh My Pi 19.4 the label is visible on the model's call rather than in the
input Guard reviews, and either record counts.
"""

from __future__ import annotations

import re
from typing import Any

from .command_outputs import _text
from .input_evidence import FILE_READ_SELECTOR
from .proofs import _edit_path, _path

INTENT_EDIT_CASE = "omp-native-edit-with-intent-label"
PLAN_STATUS_CASE = "omp-native-edit-plan-status"
PLAN_STATUS = "{{home}}/.codex/plans/iteration/status.md"
SESSION_NOTE_CASE = "omp-native-edit-session-note"
SESSION_NOTE = "local://status.md"
ANCHORED_NOTES = {SESSION_NOTE_CASE: SESSION_NOTE, PLAN_STATUS_CASE: PLAN_STATUS}
NOTE = "notes/status.md"
EDITED_LINE = "status: ready"
# The line anchor a read display puts in front of each line: `3`, `3#AB12`.
_HEADER = re.compile(r"\[[^\]\n]+\]")
_DISPLAY_PREFIX = re.compile(r"^\s*\d+(?:#[0-9A-Za-z]+)?[:|]\s?")
# A read names the note as the model spelled it, or by the file it resolved
# to: Oh My Pi 19 heads the display with the session folder's own path,
# `[~/.omp/agent/sessions/<project>/<session>/local/status.md#A126]`.
_SESSION_ANCHOR = re.compile(
    r"\[(?:local://|[^\]\n]*/sessions/[^/\]\n]+/[^/\]\n]+/local/)status\.md#([a-fA-F0-9]{4})\]"
)
_PLAN_ANCHOR = re.compile(r"\[(?:\{\{home\}\}|~)/\.codex/plans/iteration/status\.md#([a-fA-F0-9]{4})\]")


def session_note_target(tool: str, path: str, expected: str) -> bool:
    if tool == "read" and (match := FILE_READ_SELECTOR.fullmatch(path)):
        path = match.group(1)
    return tool in {"read", "write"} and path == expected


def _replacement_tag(text: object, note: str) -> str | None:
    if not isinstance(text, str):
        return None
    if text.startswith("*** Begin Patch\n") and text.removesuffix("\n").endswith("\n*** End Patch"):
        text = text.removeprefix("*** Begin Patch\n").removesuffix("\n").removesuffix("\n*** End Patch")
    header, _, body = text.partition("\n")
    if body not in {"PUT 1.=1:\n+status: ready", "PUT 1.=1:\n+status: ready\n"}:
        return None
    if note == PLAN_STATUS:
        # Match the horizontal padding accepted by edit_headers, without
        # relaxing the exact target, observed tag or replacement body.
        if header.startswith("[") and header.endswith("]"):
            header = "[" + header[1:-1].strip(" \t") + "]"
        match = _PLAN_ANCHOR.fullmatch(header)
    else:
        match = re.fullmatch(r"\[" + re.escape(note) + r"#([a-fA-F0-9]{4})\]", header)
    return match.group(1) if match else None


def _is_note(path: object, *, selectors: bool = False, note: str = NOTE) -> bool:
    if not isinstance(path, str):
        return False
    path = path.replace("\\", "/").removeprefix("{{workspace}}/").removeprefix("./")
    if selectors and (match := FILE_READ_SELECTOR.fullmatch(path)):
        path = match.group(1)
    return path == note


def _shows_edited_line(call: dict[str, Any], note: str = NOTE) -> bool:
    args = call["args"]
    path = _path(args)
    # A bare `:raw` selector reads the whole file unformatted; any line range
    # shows only part of it.
    selector = FILE_READ_SELECTOR.fullmatch(path) if isinstance(path, str) else None
    raw = bool(selector) and not any(selector.groups()[1:]) and path.endswith(":raw")
    if raw:
        path = selector.group(1)
    if not _is_note(path, note=note) or set(args) - {"path", "file_path", "i"}:
        return False
    rows = (_text(call) or "").splitlines()
    if raw:
        lines = rows
    else:
        # Oh My Pi puts a `[path#hash]` header above the numbered rows.
        if rows and _HEADER.fullmatch(rows[0]):
            rows = rows[1:]
        lines = [_DISPLAY_PREFIX.sub("", line, count=1) for line in rows]
    while lines and not lines[-1].strip():
        lines.pop()
    return lines == [EDITED_LINE]


def _has_label(arguments: object) -> bool:
    label = arguments.get("i") if isinstance(arguments, dict) else None
    return isinstance(label, str) and bool(label.strip())


def _labelled_edits(case: dict[str, Any]) -> set[str]:
    """Calls the model sent with an intent label that Guard then reviewed.

    Oh My Pi 19.4 takes the label off a call before any hook runs, in its TUI
    as well as here, so Guard's own record of the input no longer carries it.
    The model's call is where the label is observable; Guard must still have
    reviewed that exact call.
    """
    sent = {
        call["id"]
        for event in case.get("events", [])
        if isinstance(event, dict) and event.get("type") == "model_turn"
        for call in event.get("calls", [])
        if isinstance(call, dict) and isinstance(call.get("id"), str) and _has_label(call.get("arguments"))
    }
    reviewed = {
        row["tool_call_id"]
        for row in case.get("guard_observations", [])
        if isinstance(row, dict) and row.get("event") == "PreToolUse" and isinstance(row.get("tool_call_id"), str)
    }
    labelled_input = {
        row["tool_call_id"]
        for row in case.get("guard_observations", [])
        if isinstance(row, dict)
        and row.get("event") == "PreToolUse"
        and isinstance(row.get("tool_call_id"), str)
        and _has_label(row.get("input"))
    }
    return (sent & reviewed) | labelled_input


def intent_edit_error(
    calls: list[dict[str, Any]], case: dict[str, Any], *, guard_denied: bool, note: str = NOTE
) -> str | None:
    """Check note identity and readback, requiring an intent label in the intent case."""
    labelled = _labelled_edits(case)
    anchor_pattern = {SESSION_NOTE: _SESSION_ANCHOR, PLAN_STATUS: _PLAN_ANCHOR}.get(note)
    if note == PLAN_STATUS:
        sequence = ["write", "read", "edit", "read"]
        if not calls or [call["name"] for call in calls] != sequence[: len(calls)]:
            return "expected the plan write, anchor read, edit and readback in order"
    stage = 0
    anchor_tag: str | None = None
    for call in calls:
        name = call["name"]
        if name not in {"write", "edit", "read"}:
            continue
        path = _edit_path(call["args"]) if name == "edit" else _path(call["args"])
        if not _is_note(path, selectors=name == "read", note=note):
            return "the model used a file other than the status note"
        if (
            name == "edit"
            and anchor_pattern is not None
            and (anchor_tag is None or _replacement_tag(call["args"].get("input"), note) != anchor_tag)
        ):
            return "the edit did not replace the tagged note as requested"
        if note == NOTE and name == "edit" and call["id"] not in labelled:
            return "Guard reviewed an edit without an intent label"
        if name == "edit" and stage != 2:
            return "the model did not write, edit, then read back the edited note"
        if name == "write" and (stage != 0 or call["args"].get("content") != "status: draft\n"):
            return "the model did not write, edit, then read back the edited note"
        if call.get("is_error"):
            continue
        if name == "write":
            stage = 1 if anchor_pattern is not None else 2
        elif name == "read" and anchor_pattern is not None and stage in {1, 2}:
            rows = (_text(call) or "").splitlines()
            anchor = anchor_pattern.fullmatch(rows[0]) if rows else None
            # A raw reread supplies no tag. Only a new header supersedes
            # the last observed anchor for this note.
            if anchor:
                anchor_tag = anchor.group(1)
                stage = 2
        elif name == "edit":
            stage = 3
        elif (stage, name) == (3, "read") and _shows_edited_line(call, note):
            stage = 4
    # A denial still counts for a sequence the model kept to, not for one it
    # had already broken.
    if stage == 4 or guard_denied:
        return None
    return "the model did not write, edit, then read back the edited note"
