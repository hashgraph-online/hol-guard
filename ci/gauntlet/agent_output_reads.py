"""Hold the agent-output scenario to reads of the subtask it started.

The parent delegates one lookup, then reads the subtask's published output
back through Oh My Pi's ``agent://<id>`` selector, once bare and once with an
open-ended ``:1-:raw`` window. A selector naming some other id, or a read of a
real file, would leave the host-held read this case exists for unexercised.
All evidence comes from recorded host calls, not the model's prose.
"""

from __future__ import annotations

import re
from typing import Any

from .command_outputs import _text

AGENT_OUTPUT_CASE = "omp-native-task-then-read-agent-output"
AGENT_OUTPUT_PATH = re.compile(r"agent://(?P<id>[A-Za-z0-9_][A-Za-z0-9_.-]*)(?P<selector>:1-:raw)?")


def agent_output_read_error(
    calls: list[dict[str, Any]], delegated: set[str], *, require_steps: bool = True
) -> str | None:
    """Every parent read names the delegated output; ``require_steps`` also needs both reads."""
    tasks = [index for index, call in enumerate(calls) if call["name"] == "task"]
    reported = " ".join(_text(calls[index]) or "" for index in tasks)
    forms: set[bool] = set()
    for index, call in enumerate(calls):
        if call["name"] != "read" or call["id"] in delegated:
            continue
        path = call["args"].get("path") if isinstance(call.get("args"), dict) else None
        match = AGENT_OUTPUT_PATH.fullmatch(path) if isinstance(path, str) else None
        if match is None:
            return "the model read something other than the subtask's output"
        # A read before the subtask exists is out of order even when Guard denied it.
        if not tasks or index < tasks[0]:
            return "the model read the subtask's output before starting it"
        # A read Guard stopped carries no output, and holding it to one would
        # hide the false positive this scenario exists to catch.
        # A dotted longer id (`SampleLookup.part`) does not name `SampleLookup`,
        # while a sentence-final period still ends the id.
        named = re.compile(rf"(?<![A-Za-z0-9_.-]){re.escape(match['id'])}(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])")
        if call.get("is_error") is not True and not named.search(reported):
            return "the model read an output id the task result did not name"
        forms.add(match["selector"] is not None)
    if require_steps and forms != {False, True}:
        return "the model did not read the subtask's output both bare and with :1-:raw"
    return None
