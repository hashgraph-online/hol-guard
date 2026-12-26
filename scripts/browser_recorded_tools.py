#!/usr/bin/env python3
"""Compare the two built-in Claude browsers' profiles with their recorded tool lists.

``scripts/browser_tool_drift.py`` starts each driver's npm release and reads its tools. The desktop
app's browser pane and the Chrome extension have no package to start, so their tools are kept as a
recorded list next to the Gauntlet fixtures. This check fails when a list names a tool the profile
does not type, or a profile types a tool no list names.

``--listed DRIVER=FILE`` compares a newer list, saved from a session's own ``tools/list`` answer or a
JSON array of names, with the recorded one, so an added or removed tool is found before an agent
meets it. Only tool names are read from that file.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

# Profile file and recorded list of each browser that has no package.
RECORDED = {
    "claude-in-chrome": "browser.claude-in-chrome.json",
    "claude_browser": "browser.claude-browser-pane.json",
}
_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


class RecordedListError(Exception):
    """A list is missing, empty or not a list of tools."""


def _names(value: Any, source: str) -> set[str]:
    # A saved protocol answer holds the list one level down.
    if isinstance(value, dict) and isinstance(value.get("result"), dict):
        value = value["result"]
    # A partial list would report every tool on the next page as gone, or hide a new one.
    if isinstance(value, dict) and value.get("nextCursor"):
        raise RecordedListError(f"{source} is one page of a longer tool list")
    tools = value.get("tools") if isinstance(value, dict) else value
    if not isinstance(tools, list) or not tools:
        raise RecordedListError(f"{source} holds no tool list")
    names = [tool.get("name") if isinstance(tool, dict) else tool for tool in tools]
    if not all(isinstance(name, str) and _NAME.fullmatch(name) for name in names):
        raise RecordedListError(f"{source} names a tool that is not a plain slug")
    if len(set(names)) != len(names):
        raise RecordedListError(f"{source} names a tool twice")
    return set(names)


def _read(path: Path, source: str) -> set[str]:
    try:
        return _names(json.loads(path.read_text(encoding="utf-8")), source)
    except (OSError, ValueError) as error:
        raise RecordedListError(f"{source} could not be read") from error


def _compared(driver: str, what: str, expected: set[str], actual: set[str]) -> list[str]:
    findings = [f"{driver}: {name} is new and {what} does not have it" for name in sorted(actual - expected)]
    return findings + [f"{driver}: {name} is gone, but {what} still has it" for name in sorted(expected - actual)]


def drift(repository: Path, listed: dict[str, Path]) -> list[str]:
    """Every difference, one line each. An unreadable list is a finding, never a clean check."""
    findings: list[str] = []
    for driver, profile in RECORDED.items():
        try:
            recorded = _read(
                repository / "tests" / "fixtures" / "browser_drivers" / driver / "tools.json", "the recorded list"
            )
            typed = _read(repository / "contributions" / "browser-drivers" / profile, "the profile")
            findings += _compared(driver, "the profile", typed, recorded)
            if driver in listed:
                findings += _compared(driver, "the recorded list", recorded, _read(listed[driver], "the given list"))
        except RecordedListError as error:
            findings.append(f"{driver}: {error}")
    return findings


def _listed(value: str) -> tuple[str, Path]:
    driver, separator, path = value.partition("=")
    if not separator or driver not in RECORDED or not path:
        raise argparse.ArgumentTypeError(f"use DRIVER=FILE with one of: {', '.join(RECORDED)}")
    return driver, Path(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare built-in browser profiles with their recorded tools.")
    parser.add_argument("--repository", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--listed", type=_listed, action="append", default=[], metavar="DRIVER=FILE")
    options = parser.parse_args(argv)
    findings = drift(options.repository, dict(options.listed))
    for finding in findings:
        print(finding, file=sys.stderr)
    if not findings:
        print("The built-in browser profiles match their recorded tools.")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
