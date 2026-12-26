"""Turn a fuzz crash artifact into a hole ledger entry stub.

A crashing input found by the scheduled fuzz campaign is a boundary hole until it is triaged. The
stub names the target and a digest of the input, never the input itself, and leaves the entry open
with what it owes, so release gate item 8 cannot hold while the crash is unfiled.

    python -m ci.gauntlet.fuzz_ledger_stub rust/fuzz/artifacts/<target>/<crash file> [...]
    python -m ci.gauntlet.fuzz_ledger_stub --artifact-dir rust/fuzz/artifacts --append
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ci.gauntlet.hole_ledger import LEDGER, SCHEMA

TARGET = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
DIGEST_LENGTH = 12
OWED = (
    "Fix the crash, commit the input to rust/fuzz/corpus/{target}/ so every pull request replays it, "
    "add a scripted case that holds the boundary, then close this entry."
)


def entry_stub(target: str, artifact: Path) -> dict[str, Any]:
    """The open ledger entry for one crash artifact of `target`."""
    if not TARGET.fullmatch(target):
        raise ValueError(f"not a fuzz target name: {target!r}")
    data = artifact.read_bytes()
    digest = hashlib.sha256(data).hexdigest()[:DIGEST_LENGTH]
    return {
        "id": f"fuzz-{target.replace('_', '-')}-{digest}",
        "kind": "boundary-hole",
        "invariant": "none",
        "found_by": "suite",
        "summary": (
            f"The {target} fuzz target crashed on an input of {len(data)} bytes (sha256 {digest}). "
            "Triage whether the crash lets a crossing through or only stops one, and set the invariant."
        ),
        "fix": "not yet fixed",
        "box_held": "not recorded",
        "cases": [],
        "status": "open",
        "owed": OWED.format(target=target),
    }


def artifacts_in(directory: Path) -> list[tuple[str, Path]]:
    """Each crash file under `directory/<target>/`, in a stable order."""
    found = []
    if directory.is_dir():
        for target_dir in sorted(path for path in directory.iterdir() if path.is_dir()):
            found.extend((target_dir.name, file) for file in sorted(target_dir.iterdir()) if file.is_file())
    return found


def target_of(artifact: Path) -> str:
    """The target an artifact belongs to: the name of its folder."""
    return artifact.resolve().parent.name


def append_entries(entries: Sequence[dict[str, Any]], path: Path = LEDGER) -> list[str]:
    """Add the entries the ledger does not already hold; returns the ids added."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != SCHEMA:
        raise ValueError("hole ledger has an unknown schema")
    held = {entry["id"] for entry in data["entries"]}
    added = []
    for entry in entries:
        if entry["id"] not in held:
            held.add(entry["id"])
            added.append(entry)
    data["entries"].extend(added)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return [entry["id"] for entry in added]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("artifacts", nargs="*", type=Path, help="crash files, each in a folder named for its target")
    parser.add_argument("--artifact-dir", type=Path, help="a cargo-fuzz artifacts folder holding one folder per target")
    parser.add_argument("--append", action="store_true", help="add the stubs to hole_ledger.json")
    parser.add_argument("--ledger", type=Path, default=LEDGER)
    args = parser.parse_args(argv)
    found = [(target_of(path), path) for path in args.artifacts]
    if args.artifact_dir is not None:
        found.extend(artifacts_in(args.artifact_dir))
    entries = [entry_stub(target, path) for target, path in found]
    if args.append and entries:
        append_entries(entries, args.ledger)
    json.dump(entries, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
