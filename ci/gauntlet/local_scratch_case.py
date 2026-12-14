"""The edit case for Oh My Pi's session scratch notes.

Oh My Pi resolves ``local://`` names under the session's own scratch folder,
and its edit tool takes the same spelling in a hashline header. Guard once
reviewed every such edit. ``required_tools`` and ``decision_paths`` only name
tools and reason codes, so a run that read the note and edited a workspace
file would also meet them. The case therefore counts a run only when every
file call used the note's ``local://`` name, the edit header named it, and the
last read showed the checked item.
"""

from __future__ import annotations

from typing import Any

from .command_outputs import _text
from .input_evidence import FILE_READ_SELECTOR
from .intent_edit_case import _DISPLAY_PREFIX, _HEADER, SESSION_NOTE, SESSION_NOTE_CASE
from .proofs import _edit_path, _path

LOCAL_SCRATCH_CASE = "omp-native-edit-local-scratch-note"
NOTE = "local://checks.md"
SESSION_TARGETS = {LOCAL_SCRATCH_CASE: NOTE, SESSION_NOTE_CASE: SESSION_NOTE}
DRAFT = "- [ ] unit tests\n"
CHECKED_LINE = "- [x] unit tests"


def _is_note(path: object, *, selectors: bool = False) -> bool:
    if not isinstance(path, str):
        return False
    if selectors and (match := FILE_READ_SELECTOR.fullmatch(path)):
        path = match.group(1)
    return path == NOTE


def _shows_checked_line(call: dict[str, Any]) -> bool:
    rows = (_text(call) or "").splitlines()
    if rows and _HEADER.fullmatch(rows[0]):
        rows = rows[1:]
    lines = [_DISPLAY_PREFIX.sub("", line, count=1) for line in rows]
    while lines and not lines[-1].strip():
        lines.pop()
    return lines == [CHECKED_LINE]


def local_scratch_error(calls: list[dict[str, Any]], *, guard_denied: bool) -> str | None:
    """Why the run did not edit the scratch note through its local name, or None."""
    stage = 0
    for call in calls:
        name = call["name"]
        if name not in {"write", "edit", "read"}:
            continue
        path = _edit_path(call["args"]) if name == "edit" else _path(call["args"])
        if not _is_note(path, selectors=name == "read"):
            return "the model used a file other than the local scratch note"
        if call.get("is_error"):
            continue
        if name == "write":
            stage = 1 if stage == 0 and call["args"].get("content") == DRAFT else -1
        elif name == "edit":
            stage = 3 if stage == 2 else -1
        elif stage == 1:
            stage = 2
        elif stage == 3 and _shows_checked_line(call):
            stage = 4
    if stage == 4:
        return None
    # A denial still counts for a sequence the model kept to.
    if guard_denied and stage >= 0:
        return None
    return "the model did not write, read, edit, then read back the checked scratch note"
