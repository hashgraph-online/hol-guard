"""Read-only reliability replies from the selected native daemon manager."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from .native_daemon_manage import _MANAGE_OUTPUT_LIMIT, _ask, _checked_manage_answer, _daemon_manage

_RELIABILITY_TEXT_FEATURE = "daemon-reliability-text-v1"
_RELIABILITY_TEXT_LIMIT = 2 * _MANAGE_OUTPUT_LIMIT + 4 * 1024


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

    answer = _checked_manage_answer(
        _daemon_manage(
            "reliability",
            guard_home,
            args_with_features=build_args,
            output_limit=lambda features: _RELIABILITY_TEXT_LIMIT if capable(features) else _MANAGE_OUTPUT_LIMIT,
        )
    )
    if not use_text:
        return answer
    if answer.keys() == {"schema", "text"} and answer["schema"] == _RELIABILITY_TEXT_FEATURE:
        text = answer["text"]
        if isinstance(text, str) and text.startswith("Guard daemon reliability, last ") and text.endswith("\n"):
            return text
    raise RuntimeError("Guard daemon management requires the native runtime.")
