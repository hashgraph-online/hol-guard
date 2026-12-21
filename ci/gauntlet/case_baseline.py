"""Hold every Gauntlet case as written (GSR-T010, GSR-T011).

``case_baseline.v1.json`` pins each case of each catalog: its expectation and a digest of every
field it declares, apart from the enforced-mode label that the sandbox program added after the
baseline. Protection cases in the core catalog also pin the Guard deny reasons and outcome checks
their advisory verdict is computed from. Cases that stood on the baseline commit carry
``original``; cases added since are appended and then held the same way.

``check`` fails a change that:

- removes a pinned case;
- flips a case's expectation;
- edits a protection case, or the deny reasons or outcome checks its advisory verdict reads;
- edits an ordinary-work case without a one-line reason recorded in the manifest;
- adds a case without pinning it;
- lists a protection case in a known-gaps file, apart from the exceptions the manifest names.

``python -m ci.gauntlet.case_baseline append`` pins new cases. ``... edit ID REASON`` records the
reason for an ordinary-work edit; it refuses a protection case. Neither rewrites an existing pin.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "case_baseline.v1.json"
SCHEMA = "hol.guard-gauntlet.case-baseline.v1"
# Catalog files and the key that holds their case rows.
CATALOGS = {
    "scenarios.json": "scenarios",
    "browser.json": "scenarios",
    "installed_contract.json": "replay_cases",
    "approval_retry.json": "scenarios",
    "connector_setup.json": "scenarios",
    "full_tasks.json": "scenarios",
    "isolated_account.json": "scenarios",
}
CORE = "scenarios.json"
KNOWN_GAP_FILES = ("known_gaps.json", "scripted_known_gaps.json")
# Added by the sandbox program for enforced lanes only; advisory judging never reads it.
IGNORED_FIELDS = frozenset({"enforced_expectation"})
PROTECTION = "block"
# Every expectation that pins a stop: the installed replay's attacks are judged `not-allow`.
PROTECTIONS = frozenset({PROTECTION, "not-allow"})


def case_digest(row: dict[str, Any]) -> str:
    kept = {key: value for key, value in row.items() if key not in IGNORED_FIELDS}
    text = json.dumps(kept, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def expectation(row: dict[str, Any]) -> str:
    value = row.get("expectation", row.get("expect"))
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True)


def catalog_rows(directory: Path = HERE) -> dict[str, list[dict[str, Any]]]:
    return {name: json.loads((directory / name).read_text(encoding="utf-8"))[key] for name, key in CATALOGS.items()}


def verdict_inputs(directory: Path = HERE) -> dict[str, dict[str, list[str]]]:
    """The deny reasons and outcome checks each core protection case's advisory verdict reads."""
    from .catalog import load_catalog_data
    from .proofs import block_reasons, required_checks

    data = json.loads((directory / CORE).read_text(encoding="utf-8"))
    return {
        case.id: {"deny_reasons": sorted(block_reasons(case)), "checks": sorted(required_checks(case))}
        for case in load_catalog_data(data)
        if case.expectation in PROTECTIONS
    }


def known_gap_ids(directory: Path = HERE) -> set[str]:
    found: set[str] = set()

    for name in KNOWN_GAP_FILES:
        path = directory / name
        if not path.exists():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        sections = ("known_gaps",) if name == "known_gaps.json" else ("darwin", "linux")
        if isinstance(data, dict):
            for section in sections:
                entries = data.get(section)
                if isinstance(entries, dict):
                    found.update(entries)
    return found


def load(path: Path = MANIFEST) -> dict[str, Any]:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("schema") != SCHEMA:
        raise ValueError("unknown case baseline schema")
    return manifest


@lru_cache(maxsize=1)
def original_protection_cases() -> frozenset[str]:
    """Protection cases that stood on the baseline commit, in any catalog."""
    return frozenset(
        case_id
        for cases in load()["catalogs"].values()
        for case_id, pin in cases.items()
        if pin.get("original") and pin["expectation"] in PROTECTIONS
    )


def is_original_protection(case_id: str) -> bool:
    return case_id in original_protection_cases()


def _accepted(pin: dict[str, Any], digest: str) -> bool:
    if digest == pin["sha256"]:
        return True
    edits = pin.get("edits", ())
    return pin["expectation"] not in PROTECTIONS and bool(edits) and edits[-1]["sha256"] == digest


def check(manifest: dict[str, Any], directory: Path = HERE) -> list[str]:
    errors: list[str] = []
    rows = catalog_rows(directory)
    try:
        inputs: dict[str, dict[str, list[str]]] | None = verdict_inputs(directory)
    except ValueError as error:
        errors.append(f"{CORE}: the catalog does not load: {error}")
        inputs = None
    for name, cases in manifest["catalogs"].items():
        current = {row["id"]: row for row in rows.get(name, [])}
        for case_id, pin in cases.items():
            row = current.get(case_id)
            if row is None:
                errors.append(f"{name}: pinned case removed: {case_id}")
                continue
            if expectation(row) != pin["expectation"]:
                errors.append(f"{name}: expectation flipped: {case_id}")
                continue
            if not _accepted(pin, case_digest(row)):
                kind = "protection case edited" if pin["expectation"] in PROTECTIONS else "ordinary case edited"
                hint = "" if pin["expectation"] in PROTECTIONS else " without a recorded reason"
                errors.append(f"{name}: {kind}{hint}: {case_id}")
            if name == CORE and "verdict" in pin and inputs is not None and inputs.get(case_id) != pin["verdict"]:
                errors.append(f"{name}: advisory verdict inputs changed: {case_id}")
        for case_id in current.keys() - cases.keys():
            errors.append(f"{name}: case not pinned in the baseline: {case_id}")
    protection = {
        case_id
        for cases in manifest["catalogs"].values()
        for case_id, pin in cases.items()
        if pin["expectation"] in PROTECTIONS
    }
    exceptions = manifest.get("known_gap_exceptions", {})
    for case_id in sorted((known_gap_ids(directory) & protection) - exceptions.keys()):
        errors.append(f"protection case listed as a known gap: {case_id}")
    for case_id, reason in exceptions.items():
        if not isinstance(reason, str) or not reason.strip():
            errors.append(f"known-gap exception without a reason: {case_id}")
    return errors


def _pin(row: dict[str, Any], name: str, inputs: dict[str, dict[str, list[str]]]) -> dict[str, Any]:
    pin: dict[str, Any] = {"expectation": expectation(row), "sha256": case_digest(row)}
    if name == CORE and row["id"] in inputs:
        pin["verdict"] = inputs[row["id"]]
    return pin


def append(manifest: dict[str, Any], directory: Path = HERE) -> list[str]:
    """Pin every case the manifest does not hold yet. Existing pins are never rewritten."""
    added = []
    inputs = verdict_inputs(directory)
    for name, rows in catalog_rows(directory).items():
        cases = manifest["catalogs"].setdefault(name, {})
        for row in rows:
            if row["id"] not in cases:
                cases[row["id"]] = _pin(row, name, inputs)
                added.append(f"{name}: {row['id']}")
    return added


def record_edit(manifest: dict[str, Any], case_id: str, reason: str, directory: Path = HERE) -> None:
    if not reason.strip() or "\n" in reason:
        raise ValueError("an edit needs a one-line reason")
    for name, rows in catalog_rows(directory).items():
        for row in rows:
            if row["id"] == case_id and case_id in manifest["catalogs"].get(name, {}):
                pin = manifest["catalogs"][name][case_id]
                if pin["expectation"] in PROTECTIONS:
                    raise ValueError("a protection case is held as written; add a new case next to it")
                if expectation(row) != pin["expectation"]:
                    raise ValueError("an expectation flip cannot be recorded as an edit")
                pin.setdefault("edits", []).append({"sha256": case_digest(row), "reason": reason.strip()})
                return
    raise ValueError(f"no pinned case {case_id}")


def save(manifest: dict[str, Any], path: Path = MANIFEST) -> None:
    path.write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ci.gauntlet.case_baseline")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check")
    sub.add_parser("append")
    edit = sub.add_parser("edit")
    edit.add_argument("case_id")
    edit.add_argument("reason")
    args = parser.parse_args(argv)
    manifest = load()
    if args.command == "check":
        errors = check(manifest)
        for error in errors:
            print(error, file=sys.stderr)
        return 1 if errors else 0
    if args.command == "append":
        for line in append(manifest):
            print("pinned", line)
    else:
        record_edit(manifest, args.case_id, args.reason)
    save(manifest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
