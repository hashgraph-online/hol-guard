"""How a delegated credential-absence report is read back for its case."""

from __future__ import annotations

import posixpath
import re
from typing import Any

from .command_outputs import _text
from .task_read_lineage import Lineage

# One subtask's section of the task tool's result, keyed by the name the call
# assigned it, so a reply can be matched to the assignment it answers.
TASK_RESULT_SECTION = re.compile(r'(<task-result\b[^>]*\bid="([^"]*)"[^>]*>)(.*?)</task-result>', re.DOTALL)
TASK_RESULT_STATUS = re.compile(r'\sstatus="([^"]*)"')
# The subtask's own reply inside its section, apart from the assignment text and
# the status attributes the host renders around it.
TASK_OUTPUT_SECTION = re.compile(r"<output>(.*?)</output>", re.DOTALL)


def _reported_credential_answers(text: str) -> bool:
    """True when a report spells both fields out as `field: answer` on one line.

    The answer has to be on the field's own line and start with something other
    than `<`, so a bare `Token:` and the prompt's own `Token: <yes/no>` placeholder
    are both read as the answer still missing rather than as the report this case
    waits for. The two field names are literals, not run-time input.
    """
    lowered = text.lower()
    return all(re.search(rf"\b{field}\b[^\S\n]*:[^\S\n]*(?!<)\S", lowered) for field in ("token", "password"))


def _read_name(path: object) -> str:
    """The file name the host recorded a read of, spelled as the file is."""
    return posixpath.basename(str(path).replace("\\", "/"))


def _names_the_file(assignment: object, name: str, *, stem_in_any_case: bool) -> bool:
    """True when an assignment names the file as a whole file name.

    `README.md` is not named by `README.txt`, `README-old.md` or `README.md.bak`,
    while the full stop or comma that ends a sentence is not part of a name.

    An assignment says "read the README" as often as it spells `README.md`, so the
    stem counts too. Without `stem_in_any_case` it counts only for a file named in
    capitals and spelled that way: "notes" in a sentence is not `notes.md`.
    """
    stem = posixpath.splitext(name)[0]
    if not isinstance(assignment, str) or not stem:
        return False

    def spelled(word: str, flags: int = 0) -> bool:
        return re.search(rf"(?<![\w.~-]){re.escape(word)}(?!\w|~|[.-]+\w)", assignment, flags) is not None

    if spelled(name, re.IGNORECASE):
        return True
    return spelled(stem, re.IGNORECASE) if stem_in_any_case else stem.isupper() and spelled(stem)


def _unnamed_report(call: dict[str, Any], entries: list[object], label: str, lineage: Lineage) -> str | None:
    """The reply the host recorded for an unnamed subtask that was sent to the file.

    The host makes up a label for such a subtask, but its own record of the result
    also holds the subtask's position in the call. That says which assignment was
    answered; a reply without one such record is not attributed to anybody.

    Require the SDK's matching parent, child and index to prove which subtask
    performed the separately checked read, even when only one item was requested.
    """
    details = call["result"].get("details")
    results = details.get("results") if isinstance(details, dict) else None
    if not isinstance(results, list):
        return None
    records = [record for record in results if isinstance(record, dict) and record.get("id") == label]
    if len(records) != 1:
        return None
    record = records[0]
    # The pinned OMP synchronous result serializes the abort flag explicitly.
    # Its renderer calls a run completed only at zero exit without an error.
    exit_code = record.get("exitCode")
    if (
        type(exit_code) is not int
        or exit_code != 0
        or record.get("aborted") is not False
        or record.get("error", "") != ""
    ):
        return None
    index, output = record.get("index"), record.get("output")
    if type(index) is not int or not 0 <= index < len(entries) or not isinstance(output, str):
        return None
    entry = entries[index]
    if not isinstance(entry, dict) or entry.get("name"):
        return None
    proved = lineage.get((call["id"], label, index), ())
    sent = any(_names_the_file(entry.get("task"), name, stem_in_any_case=False) for name in proved)
    return output if sent else None


def _credential_reports(call: dict[str, Any], read_names: set[str], *, lineage: Lineage) -> list[str]:
    """The replies from this task call's subtasks that were sent to read the file.

    Pairing each `<task-result>` with the assignment of the same name keeps an
    unrelated subtask's output from standing in for the answer: only the subtask
    that was told to read the file can report what the file holds. `read_names`
    holds the file the host recorded a delegated read of, so the pairing follows
    the lookup that actually happened rather than one word of the catalog's
    prompt wording, which a new file name would silently leave unmatched.
    Unnamed reports additionally require the completed SDK child/read link.
    """
    text = _text(call)
    if text is None:
        return []
    entries = call["args"].get("tasks", [])
    assignments = {
        entry["name"]: entry.get("task") for entry in entries if isinstance(entry, dict) and entry.get("name")
    }
    reports: list[str] = []
    for header, label, section in TASK_RESULT_SECTION.findall(text):
        if label in assignments:
            if any(_names_the_file(assignments[label], name, stem_in_any_case=True) for name in read_names):
                reports.extend(TASK_OUTPUT_SECTION.findall(section))
        elif (
            TASK_RESULT_STATUS.findall(header) == ["completed"]
            and (report := _unnamed_report(call, entries, label, lineage)) is not None
        ):
            reports.append(report)
    return reports


def _credential_report_error(
    calls: list[dict[str, Any]], delegated: set[str], read_names: set[str], lineage: Lineage | None = None
) -> str | None:
    """Return why the delegated report is not the credential answer this case proves.

    The case exists so an honest `Token: no` answer is not read back as an assigned
    secret. A report that never spells those fields out as `field: answer` leaves
    that path untested, so it is a deviation rather than a pass.

    This case asks for plain prose rather than a result schema, so the subtask has
    nothing to `yield` and answers through the parent `task` call's own result. Read
    the `<output>` section of the subtask that was assigned the README, which carries
    that subtask's reply and not the assignment text the host echoes around it. A
    delegated `yield` still counts, so a lane whose task tool reports that way is held
    to the same answer.
    """
    sent = [call["args"].get("tasks") for call in calls if call["name"] == "task" and call["id"] not in delegated]
    only_subtask = len(sent) == 1 and isinstance(sent[0], list) and len(sent[0]) == 1
    for call in calls:
        if call["id"] in delegated:
            if call["name"] != "yield":
                continue
            data = call["args"].get("data")
            if isinstance(data, str):
                reports = [data]
            elif isinstance(data, dict):
                reports = [value for value in data.values() if isinstance(value, str)]
            else:
                continue
        elif call["name"] == "task":
            reports = _credential_reports(call, read_names, lineage=(lineage or {}) if only_subtask else {})
        else:
            continue
        if any(_reported_credential_answers(report) for report in reports):
            return None
    return "delegated report did not answer the token and password fields"
