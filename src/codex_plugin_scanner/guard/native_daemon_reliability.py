"""Read-only reliability replies from the selected native daemon manager."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

from .native_daemon_manage import _MANAGE_OUTPUT_LIMIT, _ask, _checked_manage_answer, _daemon_manage

_RELIABILITY_TEXT_FEATURE = "daemon-reliability-text-v1"
_RELIABILITY_TEXT_LIMIT = 2 * _MANAGE_OUTPUT_LIMIT + 4 * 1024


# Rust's daemon_manage_reliability_text.rs owns rendering. Check the stable v1
# envelope where it is received so incomplete transport replies cannot print
# as reports. Legacy peers still return the original report on the one call.
# Indented rows and parenthesized source notes are display copy, not markers.
_SECTIONS = (
    ("Daemon exits: ", r"[0-9]+", True),
    ("Daemon starts: ", r"[0-9]+", True),
    ("Failed launches: ", r"[0-9]+(?: \(.+\))?", True),
    ("Crash reports: ", r"(?:[0-9]+(?: \(.+\))?|[a-z_]+)", True),
    ("Repairs run: ", r"[0-9]+", False),
    ("Recovery requests: ", r"[0-9]+", True),
    ("Daemons besides the published one: ", r"(?:[a-z_]+|[0-9]+(?:, [0-9]+)*)", False),
)
_JOURNAL_DAY = r"(?:none|[0-9]{4}-[0-9]{2}-[0-9]{2})"
_JOURNAL_STATUS = (
    r"(?:ok|journal_unavailable|journal_path_unsafe|journal_scan_limit|"
    r"journal_entries_unreadable|invalid_entries_omitted)"
)
_JOURNAL_LINE = re.compile(
    rf"Journal: {_JOURNAL_STATUS}; lifecycle records from {_JOURNAL_DAY}, recovery records from {_JOURNAL_DAY}"
)


def _complete_text(text: str, *, days: int) -> bool:
    lines = text.split("\n")
    if (
        len(lines) < 5
        or lines[:2] != [f"Guard daemon reliability, last {days} days", ""]
        or lines[-3] != ""
        or lines[-1] != ""
        or _JOURNAL_LINE.fullmatch(lines[-2]) is None
    ):
        return False

    # Require each unindented heading exactly once and in order. Count-free
    # diagnostics such as an unavailable crash directory are real reports.
    section = 0
    for line in lines[2:-3]:
        if line.startswith("  ") and section > 0 and _SECTIONS[section - 1][2]:
            continue
        if section == len(_SECTIONS):
            return False
        prefix, shape, _ = _SECTIONS[section]
        if not line.startswith(prefix) or re.fullmatch(shape, line[len(prefix) :]) is None:
            return False
        section += 1
    return section == len(_SECTIONS)


def _report_args(days: int, crash_reports_dir: Path | None, *, processes: bool) -> dict[str, object]:
    args: dict[str, object] = {"days": days, "processes": processes}
    if crash_reports_dir is not None:
        args["crash_reports_dir"] = str(crash_reports_dir)
    return args


def daemon_reliability_report(
    guard_home: Path,
    *,
    days: int = 30,
    crash_reports_dir: Path | None = None,
    processes: bool = False,
) -> dict[str, object]:
    """The native reliability report for ``guard_home``; raises without the native runtime."""

    return _ask("reliability", guard_home, **_report_args(days, crash_reports_dir, processes=processes))


def daemon_reliability_text_or_legacy(
    guard_home: Path, *, days: int, crash_reports_dir: Path | None
) -> str | dict[str, object]:
    """Ask the selected executable for native text, or its original report if older."""

    def capable(features: tuple[str, ...]) -> bool:
        return _RELIABILITY_TEXT_FEATURE in features

    use_text = False

    def build_args(features: tuple[str, ...]) -> Mapping[str, object]:
        nonlocal use_text
        use_text = capable(features)
        args = _report_args(days, crash_reports_dir, processes=True)
        if use_text:
            args["format"] = "text"
        return args

    answer = _daemon_manage(
        "reliability",
        guard_home,
        args_with_features=build_args,
        output_limit=lambda features: _RELIABILITY_TEXT_LIMIT if capable(features) else _MANAGE_OUTPUT_LIMIT,
    )
    if answer is None or not use_text:
        return _checked_manage_answer(answer)
    if answer.keys() == {"schema", "text"} and answer["schema"] == _RELIABILITY_TEXT_FEATURE:
        text = answer["text"]
        if isinstance(text, str) and _complete_text(text, days=days):
            return text
    raise RuntimeError("Guard daemon reliability returned an invalid native reply.")
