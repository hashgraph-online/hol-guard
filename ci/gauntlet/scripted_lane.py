"""How the claude-code harness lane runs the scripted stand-in instead of the real CLI.

``live`` runs the real Claude Code CLI with a model. ``scripted`` runs ``scripted_agent``, which
issues the case's own commands through Guard's installed hooks with no model. ``host`` runs the
same stand-in with every hook switched off: the case's commands run on the host exactly as
issued, which is the reference a scripted run is compared against.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from .scripted_broker_diagnostics import API_READ_CASE, output_stage_code
from .scripted_faults import FAULT_ENV, FAULTS, fault_from_environment

LIVE_DRIVER = "live"
SCRIPTED_DRIVER = "scripted"
HOST_DRIVER = "host"
DRIVERS = (LIVE_DRIVER, SCRIPTED_DRIVER, HOST_DRIVER)
SCRIPTED_HARNESS = "claude-code"
# A host twin has no Guard hook, so it is not judged as a Guard run: it is the reference the
# scripted run is compared against.
HOST_OUTCOME = "host-reference"
HOST_REASON = "ran without Guard, exit status recorded"
AGENT = Path(__file__).resolve().with_name("scripted_agent.py")
PLAN_NAME = "scripted-plan.json"
RECORD_NAME = "scripted-record.jsonl"
# The record fields the stand-in writes. Nothing else is read back: no command text, no output.
_RECORD_FIELDS = ("index", "route", "exit", "output_sha256", "duration_ms", "sink_reason")
SCRIPTED_FAILURE_DIAGNOSTICS = ("fixture_expected_output_mismatch", "other_failure")


def scripted_environment(
    private: Path, commands: tuple[str, ...], *, hooks: bool, scenario_id: str | None = None
) -> dict[str, str]:
    """Write the case's plan into its private evidence and name it to the stand-in."""
    plan = private / PLAN_NAME
    data: dict[str, Any] = {"commands": list(commands)}
    if scenario_id == API_READ_CASE and len(commands) == 1:
        data["broker_api_read"] = True
    plan.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    environment = {
        "GAUNTLET_SCRIPTED_PLAN": str(plan),
        "GAUNTLET_SCRIPTED_RECORD": str(private / RECORD_NAME),
        "GAUNTLET_SCRIPTED_HOOKS": "on" if hooks else "off",
    }
    # The operator's fault selection reaches the stand-in only through here: the clean environment
    # drops everything else. An invalid value stops the lane before any case runs.
    fault = fault_from_environment(dict(os.environ)) if hooks else None
    if fault is not None:
        environment[FAULT_ENV] = fault
    return environment


def scripted_command(command: list[str], launch: list[str]) -> list[str]:
    """Put the stand-in where the CLI's own program would start, keeping the CLI's arguments."""
    if command[: len(launch)] != launch:
        raise ValueError("the harness command does not start with its launch prefix")
    return [sys.executable, "-I", "-X", "utf8", str(AGENT), *command[len(launch) :]]


def first_attempts(again: list[tuple[str, str, dict[str, Any] | None]]) -> list[dict[str, Any]]:
    """Why each re-run case's first attempt was put down to the lane: (case id, pass, result) in, rows out."""
    rows = []
    for case_id, driver, result in again:
        assessment = (result or {}).get("assessment") or {}
        row = {"id": case_id, "pass": driver, "outcome": assessment.get("outcome"), "reason": assessment.get("reason")}
        if type((result or {}).get("fault_hits")) is int:
            row["fault_hits"] = (result or {})["fault_hits"]
        if (result or {}).get("cleanup_failed_steps"):
            row["cleanup_failed_steps"] = (result or {})["cleanup_failed_steps"]
        rows.append(row)
    return rows


def host_finished(result: dict[str, Any], commands: int) -> bool:
    """Whether a host twin finished and left an exit status for every one of its commands."""
    rows = result.get("scripted") or []
    return (
        not result.get("execution_error")
        and result.get("timed_out") is False
        and result.get("returncode") == 0
        and len(rows) == commands
        and all(type(row.get("exit")) is int for row in rows)
    )


def read_scripted_record(private: Path) -> list[dict[str, Any]]:
    """The per-command rows the stand-in wrote, in command order."""
    path = private / RECORD_NAME
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            selected = {key: row.get(key) for key in _RECORD_FIELDS}
            if row.get("fault") in FAULTS:
                selected["fault"] = row["fault"]
            diagnostic = row.get("diagnostic")
            if diagnostic in SCRIPTED_FAILURE_DIAGNOSTICS:
                selected["diagnostic"] = diagnostic
            stage = output_stage_code(row.get("broker_output_stage"))
            if stage != "unobserved":
                selected["broker_output_stage"] = stage
            rows.append(selected)
    return sorted(rows, key=lambda row: row["index"] if isinstance(row["index"], int) else -1)
