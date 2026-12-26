"""The gate's preset for a task handed to a browser tool's own agent (BPN-T041a).

An acting delegated call is covered by one answer only: "This session on this site". That grant
names the relay's own random session id, so the answered call and the measured one have to be made
in one relay session. The row's site is granted first with the ordinary site choice, which opens the
page and must not cover the task: the first task has to be reviewed although that grant stands.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any

from ci.gauntlet.approval_rows import await_rows
from tests.benign_fp_gate_browser import DELEGATED_GRANT, grant_choice, row_counts

SESSION_SITE = ("allow", "session-site", "session")
# Never the row's own task, so an exact-call answer cannot stand in for the site one.
FIRST_TASK = "Open the first section of this page"


def first_task(case: Any) -> Any | None:
    """The delegated call a row's session makes before the measured one, or None.

    A row of another preset makes none, and neither does the seed navigation, which has a session of
    its own.
    """
    if case.state != DELEGATED_GRANT or "task" not in case.arguments:
        return None
    if case.arguments["task"] == FIRST_TASK:
        raise ValueError(f"{case.case_id}: the row's task must differ from the one its session answers")
    return replace(case, arguments={**case.arguments, "task": FIRST_TASK})


class FirstTaskAnswer:
    """Answers the review of a session's first task before the session goes on to the row's call."""

    def __init__(self, store: Any, before: dict[str, int], republish: Callable[[], None]) -> None:
        self._store = store
        self._republish = republish
        self.before = before

    def __call__(self, response: dict[str, Any]) -> None:
        if "error" not in response:
            raise RuntimeError("the first task ran unreviewed: the site grant covered an acting delegated call")
        await_rows(self._store, set(self.before), waiting=True, changed_from=self.before, seconds=30.0)
        grant_choice(self._store, self.before, DELEGATED_GRANT, SESSION_SITE)
        self._republish()
        self.before = row_counts(self._store)
