"""Hold the agent-output scenario to reads of the subtask it started.

The parent delegates one lookup, then reads the subtask's published output
back through Oh My Pi's ``agent://<id>`` selector three times: bare, with an
open-ended ``:1-:raw`` window and with a last-lines ``:-3`` window. A selector naming some other id, or a read of a
real file, would leave the host-held read this case exists for unexercised.
All evidence comes from recorded host calls, not the model's prose.
"""

from __future__ import annotations

import re
from itertools import pairwise
from typing import Any

from .command_outputs import _text

AGENT_OUTPUT_CASE = "omp-native-task-then-read-agent-output"
AGENT_OUTPUT_PATH = re.compile(r"agent://(?P<id>[A-Za-z0-9_][A-Za-z0-9_.-]*)(?P<selector>:1-:raw|:-3)?")
AGENT_OUTPUT_FORMS = frozenset({None, ":1-:raw", ":-3"})
# Where a task result publishes an output id: the id attribute of Oh My Pi's
# `<task-result>` envelope, the `agent://<id>` URIs it names, and the opening
# line of an async spawn (`Spawned agent `<id>``) that Oh My Pi 19.4 returns.
# Other attributes, such as `status="completed"`, and prose words are not ids.
TASK_RESULT_ID = re.compile(r"<task-result\b[^>]*?\sid=\"(?P<id>[^\"]+)\"")
PUBLISHED_URI = re.compile(r"agent://(?P<id>[A-Za-z0-9_][A-Za-z0-9_.-]*)")
SPAWNED_AGENT = re.compile(r"\ASpawned agent `(?P<id>[A-Za-z0-9_][A-Za-z0-9_.-]*)`")


def _published_ids(text: str) -> set[str]:
    """Output ids a task result publishes; a sentence-final period ends a URI's id."""
    spawned = SPAWNED_AGENT.match(text)
    return (
        {match["id"] for match in TASK_RESULT_ID.finditer(text)}
        | {match["id"].rstrip(".") for match in PUBLISHED_URI.finditer(text)}
        | ({spawned["id"]} if spawned else set())
    )


def agent_output_read_error(
    calls: list[dict[str, Any]], delegated: set[str], *, require_steps: bool = True
) -> str | None:
    """Every parent read names the one delegated output; ``require_steps`` also needs all three reads."""
    tasks = [index for index, call in enumerate(calls) if call["name"] == "task" and call["id"] not in delegated]
    # The prompt starts one subtask; with two, each read could name a different output.
    # A failed attempt the model then retries with the same arguments, such as a
    # task Guard stopped before it ran, is still that one subtask.
    if any(
        calls[earlier]["is_error"] is not True or calls[earlier].get("args") != calls[later].get("args")
        for earlier, later in pairwise(tasks)
    ):
        return "the model started more than one subtask"
    # The reads bind to the attempt that finished, so its result names the output.
    published = _published_ids((_text(calls[tasks[-1]]) or "") if tasks else "")
    forms: set[str | None] = set()
    read_ids: set[str] = set()
    for index, call in enumerate(calls):
        if call["name"] != "read" or call["id"] in delegated:
            continue
        path = call["args"].get("path") if isinstance(call.get("args"), dict) else None
        match = AGENT_OUTPUT_PATH.fullmatch(path) if isinstance(path, str) else None
        if match is None:
            return "the model read something other than the subtask's output"
        # A read before the subtask exists is out of order even when Guard denied it.
        if not tasks or index < tasks[-1]:
            return "the model read the subtask's output before starting it"
        # `agent://all` is a listing, not one subtask's output, even when Guard stops it.
        if match["id"] == "all":
            return "the model read every subtask's output instead of the one it started"
        # The id is checked whether or not Guard stopped the read: a stopped read
        # of some other output is out of scope, not a false positive.
        # The id must equal one the result published: a dotted longer id
        # (`SampleLookup.part`) does not name `SampleLookup`.
        if match["id"] not in published:
            return "the model read an output id the task result did not name"
        read_ids.add(match["id"])
        if len(read_ids) > 1:
            return "the model read two different subtask outputs"
        forms.add(match["selector"])
    if require_steps and forms != AGENT_OUTPUT_FORMS:
        return "the model did not read the subtask's output bare, with :1-:raw and with :-3"
    return None
