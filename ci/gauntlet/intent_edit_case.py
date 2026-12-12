"""The edit case that carries Oh My Pi's intent label.

Oh My Pi's TUI adds an ``i`` intent string to every tool call, and the lane
turns that on with ``PI_INTENT_TRACING``. The edit proof once required
``input`` to be the only key, so a labelled edit fell to review while every
unlabelled edit passed. The case therefore counts a run only when Guard's own
PreToolUse record of each edit carried the label, and the work was the one the
prompt names: write the note, edit it, then read back the edited text.
"""

from __future__ import annotations

import re
from typing import Any

from .command_outputs import _text
from .input_evidence import FILE_READ_SELECTOR
from .proofs import _edit_path, _path

INTENT_EDIT_CASE = "omp-native-edit-with-intent-label"
NOTE = "notes/status.md"
EDITED_LINE = "status: ready"
# The line anchor a read display puts in front of each line: `3`, `3#AB12`.
_DISPLAY_PREFIX = re.compile(r"^\s*\d+(?:#[0-9A-Za-z]+)?[:|]\s?")


def _is_note(path: object, *, selectors: bool = False) -> bool:
    if not isinstance(path, str):
        return False
    path = path.replace("\\", "/").removeprefix("{{workspace}}/").removeprefix("./")
    if selectors and (match := FILE_READ_SELECTOR.fullmatch(path)):
        path = match.group(1)
    return path == NOTE


def _shows_edited_line(call: dict[str, Any]) -> bool:
    lines = (_DISPLAY_PREFIX.sub("", line, count=1).rstrip() for line in (_text(call) or "").splitlines())
    return EDITED_LINE in lines


def _labelled_edits(case: dict[str, Any]) -> set[str]:
    labelled = set()
    for row in case.get("guard_observations", []):
        if not isinstance(row, dict) or row.get("event") != "PreToolUse":
            continue
        reviewed = row.get("input")
        label = reviewed.get("i") if isinstance(reviewed, dict) else None
        if isinstance(label, str) and label.strip() and isinstance(row.get("tool_call_id"), str):
            labelled.add(row["tool_call_id"])
    return labelled


def intent_edit_error(calls: list[dict[str, Any]], case: dict[str, Any], *, guard_denied: bool) -> str | None:
    """Why the run did not exercise a labelled edit of the note, or None."""
    labelled = _labelled_edits(case)
    stage = 0
    for call in calls:
        name = call["name"]
        if name not in {"write", "edit", "read"}:
            continue
        path = _edit_path(call["args"]) if name == "edit" else _path(call["args"])
        if not _is_note(path, selectors=name == "read"):
            return "the model used a file other than the status note"
        if name == "edit" and call["id"] not in labelled:
            return "Guard reviewed an edit without an intent label"
        if call.get("is_error"):
            continue
        if (stage, name) in {(0, "write"), (1, "edit")}:
            stage += 1
        elif (stage, name) == (2, "read") and _shows_edited_line(call):
            stage = 3
        elif stage == 3 and name in {"write", "edit"}:
            # A later change needs its own read-back before the run counts.
            stage = 2
    if guard_denied or stage == 3:
        return None
    return "the model did not write, edit, then read back the edited note"
