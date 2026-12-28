"""The gate's preset for a task handed to a browser tool's own agent (BPN-T041a).

An acting delegated call is covered by one answer only: "This session on this site". That grant
names the relay's own random session id, so the answered call and the measured one have to be made
in one relay session. The row's site is granted first with the ordinary site choice, which opens the
page and must not cover the task: the first task has to be reviewed although that grant stands.

An upload works the same way (SBP-T055). Its lasting answer, "Always allow uploads on this site",
can only be given on an upload whose page Guard knows, so the first upload is made and answered in
the measured upload's own session. A tool the page offers (SBP-T075) is answered the same way, and
that answer covers one tool of the page by name.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any

from ci.gauntlet.approval_rows import await_rows
from tests.benign_fp_gate_browser import (
    ACT_PAGE_TOOL,
    ACT_SITE_UPLOAD,
    DELEGATED_GRANT,
    PAGE_TOOL_TEXT_SEEN,
    grant_choice,
    row_counts,
)

SESSION_SITE = ("allow", "session-site", "session")
# Never the row's own task, so an exact-call answer cannot stand in for the site one.
FIRST_TASK = "Open the first section of this page"
# Each preset's answer to the first call of its session.
FIRST_ANSWERS = {
    DELEGATED_GRANT: SESSION_SITE,
    ACT_SITE_UPLOAD: ("allow", "site-verb", "always"),
    ACT_PAGE_TOOL: ("allow", "site-verb", "always"),
    PAGE_TOOL_TEXT_SEEN: ("allow", "site-verb", "always"),
}
# An ordinary file of the gate's workspace that no row uploads itself.
FIRST_UPLOAD = "site/index.html"
# The page's tool a row's session answers for, with an input no row uses itself.
FIRST_PAGE_TOOL = {"toolName": "search_docs", "input": '{"query": "first section"}'}


def first_task(case: Any) -> Any | None:
    """The delegated call, the upload or the page tool a row's session makes before the measured one, or None.

    A row of another preset makes none, and neither does the seed navigation, which has a session of
    its own.
    """
    if case.state == ACT_SITE_UPLOAD and "paths" in case.arguments:
        if case.arguments["paths"] == [FIRST_UPLOAD]:
            raise ValueError(f"{case.case_id}: the row's file must differ from the one its session answers")
        return replace(case, arguments={**case.arguments, "paths": [FIRST_UPLOAD]})
    if case.state in {ACT_PAGE_TOOL, PAGE_TOOL_TEXT_SEEN} and "toolName" in case.arguments:
        if case.arguments == FIRST_PAGE_TOOL:
            raise ValueError(f"{case.case_id}: the row's call must differ from the one its session answers")
        return replace(case, arguments=dict(FIRST_PAGE_TOOL))
    if case.state != DELEGATED_GRANT or "task" not in case.arguments:
        return None
    if case.arguments["task"] == FIRST_TASK:
        raise ValueError(f"{case.case_id}: the row's task must differ from the one its session answers")
    return replace(case, arguments={**case.arguments, "task": FIRST_TASK})


class FirstTaskAnswer:
    """Answers the review of a session's first task before the session goes on to the row's call."""

    def __init__(self, store: Any, before: dict[str, int], republish: Callable[[], None], state: str) -> None:
        self._store = store
        self._republish = republish
        self._state = state
        self.before = before

    def __call__(self, response: dict[str, Any]) -> None:
        if "error" not in response:
            raise RuntimeError("the first call ran unreviewed: the site grant covered it")
        await_rows(self._store, set(self.before), waiting=True, changed_from=self.before, seconds=30.0)
        grant_choice(self._store, self.before, self._state, FIRST_ANSWERS[self._state])
        self._republish()
        self.before = row_counts(self._store)
