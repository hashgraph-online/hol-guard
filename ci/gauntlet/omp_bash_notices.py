"""Oh My Pi bash tool notices that follow a command's stdout in its result text.

The pinned BashTool joins the command output, an empty line and its notices
with newlines: a wall-time notice for runs of at least one second, then a
shell-reset notice when the command left the session shell changed. Each
call starts in the session's directory again, so a command that runs `cd`
ends with ``Reset before the next call: cwd → <session cwd>.``

When the model sends a bash call while another one is still running, the
call runs in a copy of the session shell and the tool appends a last notice
saying so (``FORK_STATE_LOST_NOTICE``). The command's stdout is unchanged.

Only those exact notices are removed here: the reset notice when it names the
session workspace, and the copied-shell notice when it is the last line. Any
other notice, or a reset naming another directory, stays in the text so the
output check fails instead of accepting output the fixture cannot explain.
"""

from __future__ import annotations

import re
from typing import Any

# Oh My Pi's bash tool adds its wall-time notice only to runs at least this long (milliseconds).
WALL_TIME_NOTICE_MIN_MS = 1000
# The session directory as recorded evidence spells it.
SESSION_CWD = "{{workspace}}"
_RESET_PREFIX = "\nReset before the next call: "
# Pinned BashTool's notice for a call run in a copy of a busy session shell.
FORK_STATE_LOST_NOTICE = "Ran in a copy of the busy session shell; changes here won't persist."
_RESET_ITEMS = re.compile(r"(?:cwd → (?P<cwd>[^\n,]+?)(?:, set -e off)?|set -e off)\.")


def _session_cwd(value: str) -> bool:
    return value.replace("\\", "/").rstrip("/") == SESSION_CWD


def _wall_time_notice_emitted(details: dict[str, Any]) -> bool:
    emitted = details.get("wallTimeNoticeEmitted")
    if isinstance(emitted, bool):
        return emitted
    elapsed = details.get("wallTimeMs")
    return type(elapsed) in (int, float) and elapsed >= WALL_TIME_NOTICE_MIN_MS


def without_shell_reset_notice(details: dict[str, Any], text: str) -> str | None:
    """Remove a trailing session-reset notice and the separator line before it.

    Returns the text unchanged when it carries no reset notice, and None when
    the notice is malformed, names another directory, or lacks its separator.
    The wall-time notice, when the run emitted one, is left for its own check.
    """
    unforked = _without_fork_notice(details, text)
    if unforked is None:
        return None
    text = unforked
    start = text.rfind(_RESET_PREFIX)
    if start < 0:
        return text
    match = _RESET_ITEMS.fullmatch(text, start + len(_RESET_PREFIX))
    if match is None:
        return text
    cwd = match.group("cwd")
    if cwd is not None and not _session_cwd(cwd):
        return None
    rest = text[:start]
    if _wall_time_notice_emitted(details):
        return rest
    # Without a wall-time notice the empty separator line ends the rest.
    if not rest.endswith("\n"):
        return None
    return rest[:-1]


def _ends_with_reset_notice(text: str) -> bool:
    start = text.rfind(_RESET_PREFIX)
    return start >= 0 and _RESET_ITEMS.fullmatch(text, start + len(_RESET_PREFIX)) is not None


def _without_fork_notice(details: dict[str, Any], text: str) -> str | None:
    """Remove a trailing copied-shell notice, keeping any notice before it.

    The tool lists its notices after one empty line, the copied-shell notice
    after the wall-time and reset notices. When neither precedes it, the empty
    separator line goes too. Returns None when that separator is missing.
    """
    suffix = "\n" + FORK_STATE_LOST_NOTICE
    if not text.endswith(suffix):
        return text
    rest = text[: -len(suffix)]
    if _ends_with_reset_notice(rest) or _wall_time_notice_emitted(details):
        return rest
    if not rest.endswith("\n"):
        return None
    return rest[:-1]
