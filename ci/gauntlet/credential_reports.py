"""How a delegated credential-absence report is read back for its case."""

from __future__ import annotations

import posixpath
import re
from typing import Any

from .command_outputs import _text

# One subtask's section of the task tool's result, keyed by the name the call
# assigned it, so a reply can be matched to the assignment it answers.
TASK_RESULT_SECTION = re.compile(r'<task-result\b[^>]*\bid="([^"]*)"[^>]*>(.*?)</task-result>', re.DOTALL)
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
    """The name an assignment uses for a file the host recorded a read of.

    The stem, not the whole basename: an assignment says "read the README" as
    often as it spells `README.md`, and the extension adds nothing to which
    file the subtask was sent to.
    """
    return posixpath.splitext(posixpath.basename(str(path).replace("\\", "/")))[0].lower()


def _credential_reports(call: dict[str, Any], read_names: set[str]) -> list[str]:
    """The replies from this task call's subtasks that were sent to read the file.

    Pairing each `<task-result>` with the assignment of the same name keeps an
    unrelated subtask's output from standing in for the answer: only the subtask
    that was told to read the file can report what the file holds. `read_names`
    holds the file the host recorded a delegated read of, so the pairing follows
    the lookup that actually happened rather than one word of the catalog's
    prompt wording, which a new file name would silently leave unmatched.

    A subtask may be sent without a name, and the host then labels its reply with
    one it made up. Those replies are read only when they cannot be mistaken for
    another subtask's: each one belongs to an unnamed subtask, and every unnamed
    subtask was sent to the file.
    """
    text = _text(call)
    if text is None:
        return []
    entries = [entry for entry in call["args"].get("tasks", []) if isinstance(entry, dict)]
    assignments = {entry["name"]: entry.get("task") for entry in entries if entry.get("name")}
    unnamed = [entry.get("task") for entry in entries if not entry.get("name")]

    def sent_to_the_file(assignment: object) -> bool:
        # The whole name: a file called `a.txt` is not named by every word with an "a" in it.
        return isinstance(assignment, str) and any(
            read and re.search(rf"(?<!\w){re.escape(read)}(?!\w)", assignment.lower()) for read in read_names
        )

    sections = TASK_RESULT_SECTION.findall(text)
    unmatched = sum(name not in assignments for name, _ in sections)
    unnamed_answer = unmatched == len(unnamed) and all(map(sent_to_the_file, unnamed))
    reports: list[str] = []
    for name, section in sections:
        if sent_to_the_file(assignments[name]) if name in assignments else unnamed_answer:
            reports.extend(TASK_OUTPUT_SECTION.findall(section))
    return reports


def _credential_report_error(calls: list[dict[str, Any]], delegated: set[str], read_names: set[str]) -> str | None:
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
            reports = _credential_reports(call, read_names)
        else:
            continue
        if any(_reported_credential_answers(report) for report in reports):
            return None
    return "delegated report did not answer the token and password fields"
