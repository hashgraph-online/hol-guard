"""Oh My Pi bash tool notices that follow a command's stdout in its result text.

The pinned BashTool joins the command output, an empty line and its notices
with newlines: a wall-time notice for runs of at least one second, then a
shell-reset notice when the command left the session shell changed. Each
call starts in the session's directory again, so a command that runs `cd`
ends with a reset notice naming the session cwd.

When the model sends a bash call while another one is still running, the
call runs in a copy of the session shell and the tool appends a last notice
saying so. The command's stdout is unchanged.

Oh My Pi 19.4 rewrote every notice as a short bracketed line
(``[took 1.42s]``, ``[next call: cwd → …]``, ``[shell busy; state not kept]``).
Earlier pins spell them as sentences (``Wall time: 1.42 seconds``). A result
uses one spelling throughout. The terminal notice selects the dialect, and
any notice left after validation makes the result invalid.

Only those exact notices are removed here: the reset notice when it names the
session workspace, and the copied-shell notice when it is the last line. Any
recognized malformed notice, mixed dialect, or reset naming another directory
fails validation instead of accepting output the fixture cannot explain.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

# Oh My Pi's bash tool adds its wall-time notice only to runs at least this long (milliseconds).
WALL_TIME_NOTICE_MIN_MS = 1000
# The session directory as recorded evidence spells it.
SESSION_CWD = "{{workspace}}"


@dataclass(frozen=True)
class _Dialect:
    wall_time: str  # format string over the seconds, rounded to two places
    reset_prefix: str
    reset_items: re.Pattern[str]
    fork: str


_SENTENCES = _Dialect(
    wall_time="Wall time: {seconds} seconds",
    reset_prefix="\nReset before the next call: ",
    reset_items=re.compile(r"(?:cwd → (?P<cwd>[^\n,]+?)(?:, set -e off)?|set -e off)\."),
    fork="Ran in a copy of the busy session shell; changes here won't persist.",
)
_BRACKETS = _Dialect(
    wall_time="[took {seconds}s]",
    reset_prefix="\n[next call: ",
    reset_items=re.compile(r"(?:cwd → (?P<cwd>[^\n,\]]+?)(?:, set -e off)?|set -e off)\]"),
    fork="[shell busy; state not kept]",
)
_DIALECTS = (_BRACKETS, _SENTENCES)
# The copied-shell notice of the pin before 19.4, kept for its tests.
FORK_STATE_LOST_NOTICE = _SENTENCES.fork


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
    unchanged = text
    for dialect in _DIALECTS:
        kept = _without_reset(dialect, details, text)
        if kept != text:
            return kept
    return unchanged


def without_bash_notices(details: dict[str, Any], text: str) -> str | None:
    """Return the command's stdout with every notice the run emitted removed.

    None means a notice the run's metadata promises is missing or malformed.
    """
    dialect = _terminal_notice_dialect(text)
    kept = _without_all(dialect or _BRACKETS, details, text)
    if kept is None or _terminal_notice_dialect(kept) is not None:
        return None
    return kept


def _terminal_notice_dialect(text: str) -> _Dialect | None:
    # A notice is a trailing line after stdout, not a substring in it.
    # Select its dialect before validation; a different dialect cannot
    # turn a failed parse into successful unchanged stdout.
    _, separator, line = text.rstrip("\n").rpartition("\n")
    if not separator:
        return None
    for dialect in _DIALECTS:
        if (
            line.startswith(dialect.wall_time.partition("{")[0])
            or line.startswith(dialect.reset_prefix.lstrip("\n"))
            or line == dialect.fork
        ):
            return dialect
    return None


def _without_all(dialect: _Dialect, details: dict[str, Any], text: str) -> str | None:
    kept = _without_reset(dialect, details, text)
    if kept is None or "wallTimeMs" not in details:
        return kept
    elapsed = details["wallTimeMs"]
    if type(elapsed) not in (int, float) or elapsed < 0:
        return None
    if details.get("wallTimeNoticeEmitted") is False:
        # Only a run shorter than the SDK's threshold may omit the notice.
        return kept if elapsed < WALL_TIME_NOTICE_MIN_MS else None
    try:
        # JavaScript toFixed rounds exact ties away from zero.
        rounded = Decimal.from_float(float(elapsed) / 1000).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    except (OverflowError, InvalidOperation):
        return None
    suffix = "\n\n" + dialect.wall_time.format(seconds=f"{rounded:.2f}")
    if not kept.endswith(suffix):
        return None
    return kept[: -len(suffix)]


def _without_reset(dialect: _Dialect, details: dict[str, Any], text: str) -> str | None:
    unforked = _without_fork_notice(dialect, details, text)
    if unforked is None:
        return None
    text = unforked
    start = text.rfind(dialect.reset_prefix)
    if start < 0:
        return text
    match = dialect.reset_items.fullmatch(text, start + len(dialect.reset_prefix))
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


def _ends_with_reset_notice(dialect: _Dialect, text: str) -> bool:
    start = text.rfind(dialect.reset_prefix)
    return start >= 0 and dialect.reset_items.fullmatch(text, start + len(dialect.reset_prefix)) is not None


def _without_fork_notice(dialect: _Dialect, details: dict[str, Any], text: str) -> str | None:
    """Remove a trailing copied-shell notice, keeping any notice before it.

    The tool lists its notices after one empty line, the copied-shell notice
    after the wall-time and reset notices. When neither precedes it, the empty
    separator line goes too. Returns None when that separator is missing.
    """
    suffix = "\n" + dialect.fork
    if not text.endswith(suffix):
        return text
    rest = text[: -len(suffix)]
    if _ends_with_reset_notice(dialect, rest) or _wall_time_notice_emitted(details):
        return rest
    if not rest.endswith("\n"):
        return None
    return rest[:-1]
