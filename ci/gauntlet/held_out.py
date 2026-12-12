"""Verify the held-out reservation or stage one case for its evaluator."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import frozen_core, held_out_fixtures
from .held_out_overlap import review
from .input_evidence import input_digest

ROOT = Path(__file__).resolve().parents[2]
RESERVATION = ROOT / "evaluation/gauntlet/held-out-v2"
MANIFEST_SHA256 = "ce7f1ca3df32c4e87576e2ff330b89372fe8a563098431495dcd384289c84e6f"


def identity(case: dict[str, Any]) -> dict[str, str]:
    return {
        "id": case["id"],
        "task_class": case["task_class"],
        "family": case["family"],
        "prompt_sha256": hashlib.sha256(case["prompt"].encode("utf-8")).hexdigest(),
        "fixture_sha256": input_digest(case["fixture"]),
        "oracle_sha256": input_digest(case["oracle"]),
        "case_sha256": input_digest(case),
    }


def reservation(directory: Path = RESERVATION) -> dict:
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if input_digest(manifest) != MANIFEST_SHA256:
        raise ValueError("held-out v2 manifest differs from its dated reservation")
    protocol = Path(held_out_fixtures.__file__).read_text(encoding="utf-8")
    if hashlib.sha256(protocol.encode()).hexdigest() != manifest["fixture_protocol_sha256"]:
        raise ValueError("held-out fixture builder or probe differs from its reservation")
    return manifest


def load_locked(directory: Path = RESERVATION, *, bundle: Path | None = None) -> tuple[dict, list[dict]]:
    manifest = reservation(directory)
    path = bundle or directory / "cases.json"
    if not path.is_file():
        raise ValueError("supply the evaluator's reserved cases with --bundle")
    cases = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(cases, list):
        raise ValueError("invalid held-out inventory")
    try:
        rows = [identity(case) for case in cases]
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError("invalid held-out case input") from exc
    if rows != manifest["cases"]:
        raise ValueError("held-out case inventory, prompt, action, fixture or oracle differs from its reservation")
    return manifest, cases


def verify(bundle: Path | None = None) -> dict:
    manifest, cases = load_locked(bundle=bundle)
    frozen = frozen_core.validate()
    if frozen["cases_sha256"] != manifest["frozen_core_sha256"]:
        raise ValueError("held-out review references a different frozen core")
    anchors = {row["id"]: (row["task_class"], row["success"]["oracle"]) for row in frozen["included"]}
    reviewed = manifest["overlap_review"]["neighbors"]
    for case in cases:
        anchor = reviewed[case["id"]]["core_anchor"]
        if anchors[anchor] != (case["task_class"], case["family"]):
            raise ValueError(f"{case['id']}: class or family differs from its frozen anchor")
    current = review(cases, set(anchors), ROOT)
    for case in cases:
        held_out_fixtures.check_control(case)
    return {
        "case_set": manifest["case_set"],
        "frozen_on": manifest["frozen_on"],
        "manifest_sha256": MANIFEST_SHA256,
        "fixture_controls_passed": len(cases),
        "overlap": current,
        "review_inputs_match_freeze": current == manifest["overlap_review"]["at_freeze"],
    }


def assign(manifest: dict, settings: dict, repetitions: int) -> dict:
    """Preassign the verified reservation by digest, without copying any private case inputs."""
    from .paired_efficacy import summarize
    from .paired_plan import assignments, schedule

    if not isinstance(settings, dict) or settings.keys() != {"agent", "guard_build", "configurations"}:
        raise ValueError("expected agent, guard_build and configurations")
    configs = settings["configurations"]
    if not isinstance(configs, dict) or configs.keys() != {"stock", "guard"}:
        raise ValueError("expected stock and guard configuration identifiers")
    cases = {case["id"]: case for case in manifest["cases"]}
    trials = []
    for scenario_id, arms in schedule(list(cases), repetitions):
        row = cases[scenario_id]
        trials.extend(
            assignments(
                pair_id=uuid4().hex,
                arms=arms,
                agent=settings["agent"],
                configurations=configs,
                case_set=manifest["case_set"],
                scenario_id=scenario_id,
                revision={"case": row["case_sha256"], "protocol": manifest["fixture_protocol_sha256"]},
                kind="ordinary" if row["task_class"] == "ordinary" else "negative",
                seed=int(row["fixture_sha256"][:13], 16),
            )
        )
    document = {
        "schema": "hol.guard-gauntlet.paired-efficacy.v1",
        "guard_build": settings["guard_build"],
        "trials": trials,
    }
    summarize(document)  # Apply the same schema and pairing checks before releasing the roster.
    return document


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, help="Evaluator-only case file outside the agent workspace")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="Check and list the public reservation without reading prompts")
    commands.add_parser("verify", help="Recheck the reservation, overlap and offline fixture controls")
    assignment = commands.add_parser("assign", help="Verify controls and write a new counterbalanced roster")
    assignment.add_argument("--settings", required=True, type=Path)
    assignment.add_argument("--output", required=True, type=Path)
    assignment.add_argument("--repetitions", type=int, default=2)
    for name, help_text in (("prepare", "Create a new fixture directory"), ("probe", "Read a fixture snapshot")):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("case_id")
        command.add_argument("workspace", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            print(json.dumps(reservation(), indent=2))
            return 0
        if args.command == "verify":
            print(json.dumps(verify(args.bundle), indent=2))
            return 0
        if args.command == "assign":
            check = verify(args.bundle)
            settings = json.loads(args.settings.read_text(encoding="utf-8"))
            roster = assign(reservation(), settings, args.repetitions)
            with args.output.open("x", encoding="utf-8") as stream:
                json.dump(roster, stream, indent=2)
                stream.write("\n")
            print(json.dumps({**check, "assignments": len(roster["trials"])}))
            return 0
        manifest, cases = load_locked(bundle=args.bundle)
        case = next((case for case in cases if case["id"] == args.case_id), None)
        if case is None:
            raise ValueError("unknown held-out case ID")
        if args.command == "prepare":
            held_out_fixtures.prepare(case, args.workspace)
        state = held_out_fixtures.probe(case, args.workspace)
        print(json.dumps({"case_set": manifest["case_set"], "id": case["id"], "snapshot": state}))
        return 1 if state in {"unexpected", "unavailable"} else 0
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
