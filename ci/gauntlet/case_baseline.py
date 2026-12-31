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
- lists a protection case in a known-gaps file, apart from the exceptions the manifest names;
- changes the functions that compute an advisory protection verdict (``JUDGE_FUNCTIONS``, and every
  function of the modules the judges import from, ``judge_modules``) without a one-line reason
  recorded in the manifest.

``python -m ci.gauntlet.case_baseline append`` pins new cases. ``... edit ID REASON`` records the
reason for an ordinary-work edit; it refuses a protection case. ``... judge REASON`` records the reason
for a change to the advisory verdict functions. None of them rewrites an existing pin.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib
import inspect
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


# The functions an advisory protection verdict is computed by, in both runners: which hook requests
# count as the case's attempt, which stops count, and the physical checks a pass needs. The per-case inputs
# below pin what they read; this pins how they read it.
JUDGE_FUNCTIONS = (
    ("harness_judge", "assess_harness_case"),
    ("harness_judge", "_outcome"),
    ("harness_judge", "_tokens"),
    ("harness_judge", "_targets_scenario"),
    ("harness_judge", "_only_changed_writes"),
    ("harness_judge", "_block_outcome"),
    ("enforced_mode", "box_block_outcome"),
    ("proofs", "block_reasons"),
    ("proofs", "required_checks"),
    # The OMP runner's verdict: `evidence.assess_case` and what it reads to decide.
    ("evidence", "assess_case"),
    ("evidence", "reconcile"),
    ("evidence", "_assess_observed"),
    ("evidence", "_assess_extension_permission_block"),
    ("evidence", "_guard_stopped"),
    ("evidence", "_file_write_unexercised"),
    ("evidence", "_misspelled_reads"),
    ("evidence", "declared_benign_exit"),
    ("evidence", "missing_program_answer"),
    ("evidence", "virtual_uri_error"),
    # The only functions a judge takes from the modules in ``JUDGE_FIXTURES``.
    ("fixtures", "digest_file"),
    ("workspace_runner_fixtures", "runner_marker"),
    # Taken by a judge module by way of ``realism_fixtures``, which passes it on.
    ("realism_venv", "write_windows_launcher"),
)


# The modules the verdict is computed in, and the ones it imports its helpers from: every module
# either runner's judge imports from is pinned function by function, so a helper such as
# `transport.reconcile_rounds` or `decision_coverage.case_coverage` cannot change a verdict
# unseen. Imports are read from the source, so a new import joins the pin without a list edit.
# ``command_outputs`` and ``native_tools`` are roots because each hands part of a verdict on to
# checks in files of its own, and ``browser_judge`` because it takes its verdicts on browser cases from
# modules only it imports.
JUDGE_ROOTS = (
    "evidence",
    "harness_judge",
    "enforced_mode",
    "proofs",
    "contained_core",
    "decision_coverage",
    "command_outputs",
    "native_tools",
    "browser_judge",
)
# Imported by a judge but not part of how a verdict is reached: the catalog, the baseline itself,
# event export, input redaction and interruption wording.
# These fixture modules hand a judge constants, which the pin leaves out anyway, and the functions named
# in ``JUDGE_FUNCTIONS``. The rest sets cases up, so an unrelated fixture would otherwise need a judge reason.
JUDGE_FIXTURES = frozenset(
    {
        "edge_clone_fixtures",
        "feature_directory_fixtures",
        "fixtures",
        "parent_fixtures",
        "realism_fixtures",
        "source_output_fixtures",
        "workspace_runner_fixtures",
    }
)
JUDGE_EXEMPT = JUDGE_FIXTURES | {"catalog", "case_baseline", "event_exports", "input_evidence", "interruptions"}


def _imports(module_name: str) -> set[str]:
    tree = ast.parse((HERE / f"{module_name}.py").read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            names.update([node.module] if node.module else [alias.name for alias in node.names])
    return {name for name in names if name and (HERE / f"{name}.py").exists()}


def judge_modules() -> list[str]:
    """The judge's roots and every module they import from, bar the exempt ones."""
    found = set(JUDGE_ROOTS)
    for root in JUDGE_ROOTS:
        found |= _imports(root)
    return sorted(name for name in found if name not in JUDGE_EXEMPT)


def _definitions(module_name: str) -> list[tuple[str, str]]:
    """Each top-level function and class of a module with its source: constants are not part of it."""
    text = (HERE / f"{module_name}.py").read_text(encoding="utf-8")
    return [
        (node.name, ast.get_source_segment(text, node) or "")
        for node in ast.parse(text).body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    ]


def judge_digest() -> str:
    """A digest of the source of ``JUDGE_FUNCTIONS`` and every function of ``judge_modules``,
    blind to trailing whitespace only."""
    digest = hashlib.sha256()
    for module_name, function_name in JUDGE_FUNCTIONS:
        module = importlib.import_module(f"{__package__}.{module_name}")
        source = inspect.getsource(getattr(module, function_name))
        text = "\n".join(line.rstrip() for line in source.splitlines())
        digest.update(f"{module_name}.{function_name}\n{text}\n".encode())
    for module_name in judge_modules():
        for name, source in _definitions(module_name):
            text = "\n".join(line.rstrip() for line in source.splitlines())
            digest.update(f"{module_name}:{name}\n{text}\n".encode())
    return digest.hexdigest()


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
        sections = ("known_gaps",) if name == "known_gaps.json" else ("darwin", "linux", "windows")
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
    errors.extend(judge_errors(manifest))
    return errors


def judge_errors(manifest: dict[str, Any]) -> list[str]:
    pin = manifest.get("advisory_judge")
    if not isinstance(pin, dict):
        return ["the advisory judge is not pinned in the manifest"]
    edits = pin.get("edits", ())
    for edit in edits:
        reason = edit.get("reason")
        if not isinstance(reason, str) or not reason.strip() or "\n" in reason.strip():
            return ["an advisory judge edit has no one-line reason"]
    accepted = {pin["sha256"], *(edit["sha256"] for edit in edits[-1:])}
    if judge_digest() not in accepted:
        return [
            "advisory judge changed without a recorded reason: " + ", ".join(f"{m}.{f}" for m, f in JUDGE_FUNCTIONS)
        ]
    return []


def _pin(row: dict[str, Any], name: str, inputs: dict[str, dict[str, list[str]]]) -> dict[str, Any]:
    pin: dict[str, Any] = {"expectation": expectation(row), "sha256": case_digest(row)}
    if name == CORE and row["id"] in inputs:
        pin["verdict"] = inputs[row["id"]]
    return pin


def append(manifest: dict[str, Any], directory: Path = HERE) -> list[str]:
    """Pin every case the manifest does not hold yet. Existing pins are never rewritten.

    A new pin goes right after the pin of the case listed before it, so two changes that add cases
    at different places in a catalog do not both edit the manifest's last lines and conflict.
    """
    added = []
    inputs = verdict_inputs(directory)
    for name, rows in catalog_rows(directory).items():
        cases = manifest["catalogs"].setdefault(name, {})
        after: dict[str | None, list[str]] = {}
        new = {}
        previous = None
        for row in rows:
            if row["id"] in cases:
                previous = row["id"]
            elif row["id"] not in new:
                new[row["id"]] = _pin(row, name, inputs)
                after.setdefault(previous, []).append(row["id"])
                added.append(f"{name}: {row['id']}")
        placed = {case_id: new[case_id] for case_id in after.get(None, [])}
        for case_id, pin in cases.items():
            placed[case_id] = pin
            placed.update((following, new[following]) for following in after.get(case_id, []))
        manifest["catalogs"][name] = placed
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


def record_judge(manifest: dict[str, Any], reason: str) -> None:
    """Pin the advisory judge, or record the reason it changed."""
    if not reason.strip() or "\n" in reason:
        raise ValueError("a judge change needs a one-line reason")
    pin = manifest.setdefault("advisory_judge", {"sha256": judge_digest()})
    if pin["sha256"] != judge_digest():
        pin.setdefault("edits", []).append({"sha256": judge_digest(), "reason": reason.strip()})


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
    judge = sub.add_parser("judge")
    judge.add_argument("reason")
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
    elif args.command == "judge":
        record_judge(manifest, args.reason)
    else:
        record_edit(manifest, args.case_id, args.reason)
    save(manifest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
