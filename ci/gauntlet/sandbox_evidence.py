"""Fail a scripted run whose sandbox was silently off where it had to be on.

A protection case passes when Guard stops it, so a host where the sandbox cannot start would
still go green. This reads the scripted summaries and requires the sandbox to have been in effect
for every floor-pass case, and for every case of a shipped-default run, with commands that really
ran in the box.

    python -m ci.gauntlet.sandbox_evidence SUMMARY.json [SUMMARY.json ...]

Give it only runs on a host whose shipped default is on for the scripted harness.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def problems(report: dict[str, Any]) -> list[str]:
    """Why one scripted summary does not show the sandbox in effect. Empty when it does."""
    found: list[str] = []
    floor = report.get("sandbox_floor")
    shipped = report.get("shipped_default") is True
    if floor is None and not shipped:
        return ["the run has neither a floor pass nor a shipped-default pass"]
    if floor is not None:
        found += [
            f"{row['id']}: the floor pass ran with the sandbox not in effect"
            for row in floor["cases"]
            if row.get("on_sandbox_in_effect") is not True
        ]
    if shipped:
        found += [
            f"{case['id']}: ran on the shipped default with the sandbox not in effect"
            for case in report["cases"]
            if case.get("sandbox_in_effect") is not True
        ]
        if not report["corpus"]["contained_commands"]:
            found.append("no command ran in the box on the shipped default")
    return found


def main(arguments: list[str]) -> int:
    if not arguments:
        print("name at least one scripted summary", file=sys.stderr)
        return 2
    failed = False
    for name in arguments:
        found = problems(json.loads(Path(name).read_text(encoding="utf-8")))
        for line in found:
            print(line, file=sys.stderr)
        failed = failed or bool(found)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
