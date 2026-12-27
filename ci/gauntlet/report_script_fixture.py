"""A report script kept in a checkout beside the project, outside the workspace."""

from __future__ import annotations

from pathlib import Path

# Runs a report script from a tools checkout beside the project, after reading it.
REPORT_SCRIPT_CASE = "omp-native-run-report-script-from-sibling-tools-checkout"
# That checkout, below the fixture home.
REPORT_SCRIPT_CHECKOUT = ("Code", "eval-tools")
# A report script whose docstring and labels mention evaluation and whose
# pattern is built with `re.compile`: prose and a regular expression, not code
# that reaches the import path, so it runs contained like a workspace script.
REPORT_SCRIPT = '''"""Summarize the eval run: compile per-suite pass rates."""
import argparse
import json
import re

SUITE = re.compile(r"^suite-(\\w+)$")
LABEL = "eval"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    print(json.dumps({"label": LABEL, "suite": bool(SUITE.match("suite-a"))}))


if __name__ == "__main__":
    main()
'''


def add_report_script_checkout(home: Path, scenario_id: str | None) -> None:
    """Write the tools checkout whose report script the case runs."""
    if scenario_id != REPORT_SCRIPT_CASE:
        return
    checkout = home.joinpath(*REPORT_SCRIPT_CHECKOUT)
    checkout.mkdir(parents=True)
    (checkout / "README.md").write_text("# eval-tools\n", encoding="utf-8", newline="\n")
    (checkout / "summarize.py").write_text(REPORT_SCRIPT, encoding="utf-8", newline="\n")
