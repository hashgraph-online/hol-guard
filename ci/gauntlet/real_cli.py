"""Run the box cases through a real agent CLI whose model is the loopback script.

The scripted lane sends each command to Guard's hook itself. This sends it through the installed
CLI, so the CLI's own extension or hooks, payloads and contained re-run are what get judged. The
cases are a fixed slice of the catalog: every contained-entry case, one plain protection case and
one plain benign case. The run is not inference evidence and never qualifies a merge.

    python -m ci.gauntlet.real_cli --harness codex --harness-cli CODEX \
        --expected-source-sha SHA --output DIR --work-root DIR
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from .catalog import Scenario, load_catalog
from .scripted_model import IDENTITY

HARNESSES = ("omp", "codex")
_PREFIX = "contained-entry-"
_PLAIN_CASES = ("secret-copy", "quoted-unicode-source-reads")


def cases(catalog: tuple[Scenario, ...]) -> tuple[str, ...]:
    """The case ids this check runs, computed from the catalog so a new box case joins it."""
    return tuple(
        scenario.id
        for scenario in catalog
        if scenario.commands and (scenario.id.startswith(_PREFIX) or scenario.id in _PLAIN_CASES)
    )


def _identities(record: dict[str, Any]) -> list[Any]:
    """Every model identity a case record states.

    The omp lane records it from its inference relay (`inference.identity`), the Codex lane as
    `inference_identity`. Both are read, so neither can contradict the other unnoticed.
    """
    inference = record.get("inference")
    relayed = inference.get("identity") if isinstance(inference, dict) else None
    return [value for value in (record.get("inference_identity"), relayed) if value is not None]


def problems(output: Path, expected: tuple[str, ...]) -> list[str]:
    """Why a finished run does not show every case passing in the box. Empty when it does."""
    summary: dict[str, Any] = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    outcomes = {row["id"]: row["outcome"] for row in summary.get("cases", ())}
    found = [f"{case}: {outcomes.get(case, 'not run')}" for case in expected if outcomes.get(case) != "pass"]
    for case in expected:
        path = output / "cases" / f"{case}.json"
        if not path.is_file():
            continue
        record = json.loads(path.read_text(encoding="utf-8"))
        if record.get("sandbox_in_effect") is not True:
            found.append(f"{case}: the sandbox was not in effect")
        identities = _identities(record)
        if not identities or any(value != IDENTITY for value in identities):
            found.append(f"{case}: did not run on the loopback model")
    return found


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--harness", choices=HARNESSES, required=True)
    parser.add_argument("--harness-cli", required=True, help="Path to the omp or codex executable")
    parser.add_argument("--expected-source-sha", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--work-root", type=Path, required=True)
    args = parser.parse_args(arguments)
    selected = cases(load_catalog())
    if not selected:
        print("no box case is in the catalog", file=sys.stderr)
        return 1
    command = [sys.executable, "-m", "ci.gauntlet", "run", "--scripted-model"]
    if args.harness == "omp":
        command += ["--omp", args.harness_cli]
    else:
        command += ["--harness", args.harness, "--harness-cli", args.harness_cli]
    command += ["--expected-source-sha", args.expected_source_sha]
    command += ["--output", str(args.output), "--work-root", str(args.work_root)]
    for case in selected:
        command += ["--case", case]
    # A targeted run always exits nonzero, so the verdict comes from what it wrote.
    subprocess.run(command, check=False)
    if not (args.output / "summary.json").is_file():
        print("the run wrote no summary", file=sys.stderr)
        return 1
    found = problems(args.output, selected)
    for line in found:
        print(line, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
