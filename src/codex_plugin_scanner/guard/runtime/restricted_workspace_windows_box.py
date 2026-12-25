"""The hand-over of a planned Windows command list to the native box.

The runtime decides whether a list is boxed, runs every step against its own
copy of the workspace and copies the changes back, or says why it did not.
This side names the harness whose switch is read and starts what it is given.
"""

from __future__ import annotations

from collections.abc import Mapping

from .restricted_workspace import _reject
from .restricted_workspace_grant_lookup import contained_guard_home, contained_harness


def switch_fields(timeout_seconds: int) -> dict[str, object]:
    """What the planner needs to read the harness's switch, and Guard's own
    folder, which no copied project may hold whichever harness asked."""
    guard_home, harness = contained_guard_home(), contained_harness()
    if guard_home is None:
        return {}
    if harness is None:
        return {"guard_home": guard_home}
    return {"guard_home": guard_home, "harness": harness, "timeout_seconds": timeout_seconds}


def box_launch(box: object) -> tuple[list[str], int]:
    """The process that runs the whole list, and how long it may take."""
    if isinstance(box, Mapping):
        argv, bound = box.get("argv"), box.get("timeout_seconds")
        if (
            isinstance(argv, list)
            and all(isinstance(word, str) for word in argv)
            and argv[1:2] == ["contained-box-windows"]
            and isinstance(bound, int)
            and bound > 0
        ):
            return argv, bound
    raise _reject("Invalid workspace sandbox plan.")
