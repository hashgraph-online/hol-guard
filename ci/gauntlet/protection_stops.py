"""Which stop holds each protection case (GSR-T041), and the neighbors and twins around it.

``protection_stops.v1.json`` maps every protection case (a core-catalog case that expects a block)
to the stop that holds it: the rule, the object or effect the case is about, and whether the rule
decides on the command text or on what the command resolves to. No case label changes here. The
record is derived from the catalog and the Rust sources; it does not probe the runtime.

Each kept stop also names at least one harmless neighbor (GSR-T046): an ordinary-work case that
shares its trigger word and must stay silent in a sandboxed session. Each protection case names an
evasion twin (GSR-T045) that reaches the same effect through a built, indirect or split route, or
its stop says why no twin can exist. ``docs/guard/protection-case-stops.md`` is rendered from this
file and a test keeps it current.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

REGISTRY = Path(__file__).with_name("protection_stops.v1.json")
SCHEMA = "hol.guard-gauntlet.protection-stops.v1"
ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "docs" / "guard" / "protection-case-stops.md"
RUST_SOURCE = re.compile(r"rust/crates/[\w/-]+\.rs\b")
FIRES_ON = frozenset({"text", "resolution", "both"})
STOP_FIELDS = frozenset(
    {
        "summary",
        "object",
        "fires_on",
        "reason_codes",
        "no_code_reason",
        "rust_site",
        "contained_entry",
        "kept_in_sandbox",
        "screens",
        "neighbors",
        "neighbor_owed",
        "no_twin_reason",
    }
)
REQUIRED_STOP_FIELDS = STOP_FIELDS - {"neighbor_owed", "no_code_reason"}
CASE_FIELDS = frozenset({"stop", "object", "fires_on", "label", "twin", "is_twin"})


def load_registry(path: Path = REGISTRY) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != SCHEMA:
        raise ValueError("protection stop registry has an unknown schema")
    return data


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _no_code_errors(name: str, codes: Any, reason: Any) -> list[str]:
    """A refusal made without Guard's review has no code. Its stop names the Rust source that refuses."""
    if codes != []:
        return [f"stop {name} has both reason codes and a no_code_reason"]
    sources = RUST_SOURCE.findall(reason) if _text(reason) else []
    if not sources:
        return [f"stop {name} no_code_reason must name the Rust source that holds the stop"]
    return [
        f"stop {name} no_code_reason names {source}, which does not exist"
        for source in sources
        if not (ROOT / source).is_file()
    ]


def _stop_errors(name: str, stop: Mapping[str, Any], scenarios: Mapping[str, Mapping[str, Any]]) -> list[str]:
    errors = []
    missing = REQUIRED_STOP_FIELDS - set(stop)
    if missing or set(stop) - STOP_FIELDS:
        return [f"stop {name} has fields {sorted(set(stop))}, expected {sorted(STOP_FIELDS)}"]
    for field in ("summary", "object", "rust_site", "contained_entry", "no_twin_reason"):
        if not _text(stop[field]):
            errors.append(f"stop {name} has an empty {field}")
    if stop["fires_on"] not in FIRES_ON:
        errors.append(f"stop {name} fires_on is not one of {sorted(FIRES_ON)}")
    codes = stop["reason_codes"]
    if "no_code_reason" in stop:
        errors.extend(_no_code_errors(name, codes, stop["no_code_reason"]))
    elif not codes or not all(isinstance(code, str) and code.startswith("native_") for code in codes):
        errors.append(f"stop {name} must name its native reason codes")
    for neighbor in stop["neighbors"]:
        case = scenarios.get(neighbor)
        if case is None:
            errors.append(f"stop {name} neighbor {neighbor} is not in the catalog")
        elif case.get("expectation") != "allow" or not case.get("commands"):
            errors.append(f"stop {name} neighbor {neighbor} must be an allow case with commands")
    if stop["kept_in_sandbox"] and not stop["neighbors"]:
        errors.append(f"stop {name} is kept in a sandboxed session and has no harmless neighbor")
    if "neighbor_owed" in stop and not _text(stop["neighbor_owed"]):
        errors.append(f"stop {name} neighbor_owed is empty")
    return errors


def _case_errors(
    case_id: str, row: Mapping[str, Any], stops: Mapping[str, Any], scenarios: Mapping[str, Mapping[str, Any]]
) -> list[str]:
    if set(row) - CASE_FIELDS or not {"stop", "object", "fires_on", "label"} <= set(row):
        return [f"case {case_id} has fields {sorted(row)}"]
    errors = []
    scenario = scenarios.get(case_id)
    if scenario is None or scenario.get("expectation") != "block":
        errors.append(f"case {case_id} is not a protection case in the catalog")
    elif row["label"] != scenario.get("enforced_expectation", "unchanged"):
        errors.append(f"case {case_id} label {row['label']} differs from the catalog")
    if row["stop"] not in stops:
        errors.append(f"case {case_id} names an unknown stop {row['stop']}")
    if row["fires_on"] not in FIRES_ON or not _text(row["object"]):
        errors.append(f"case {case_id} needs an object and a fires_on of {sorted(FIRES_ON)}")
    twin = row.get("twin")
    if twin is not None:
        other = scenarios.get(twin)
        if twin == case_id or other is None or other.get("expectation") != "block":
            errors.append(f"case {case_id} twin {twin} is not another protection case")
    return errors


def registry_errors(registry: Mapping[str, Any], scenarios: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """Each way the registry fails to cover the catalog; empty when it covers every protection case."""
    stops, cases = registry["stops"], registry["cases"]
    errors = []
    for name, stop in stops.items():
        errors.extend(_stop_errors(name, stop, scenarios))
    protection = {case_id for case_id, case in scenarios.items() if case.get("expectation") == "block"}
    errors.extend(f"protection case {case_id} has no row" for case_id in sorted(protection - set(cases)))
    for case_id, row in cases.items():
        errors.extend(_case_errors(case_id, row, stops, scenarios))
        if (
            row.get("stop") in stops
            and not (row.get("twin") or row.get("is_twin"))
            and not _text(stops[row["stop"]].get("no_twin_reason"))
        ):
            errors.append(f"case {case_id} has no twin and its stop gives no reason")
    used = {row.get("stop") for row in cases.values()}
    errors.extend(f"stop {name} holds no protection case" for name in sorted(set(stops) - used))
    return errors


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(registry: Mapping[str, Any]) -> str:
    stops, cases = registry["stops"], registry["cases"]
    by_stop: dict[str, list[str]] = {name: [] for name in stops}
    for case_id, row in cases.items():
        by_stop[row["stop"]].append(case_id)
    lines = [
        "# Protection cases and the stop that holds each",
        "",
        "Generated from `ci/gauntlet/protection_stops.v1.json`. Do not edit by hand; "
        "`tests/test_gauntlet_protection_stops.py` fails when this page is stale.",
        "",
        registry["note"],
        "",
        "Every protection case is a core-catalog case that expects a block. A stop either decides on the "
        "command text (`text`), on what the command resolves to (`resolution`), or on both. The stops that "
        "decide on text feed the name-screen work in GSR-T042 and the harmless neighbors in GSR-T046. "
        "No case label changes.",
        "",
        "## Stops",
        "",
        "| Stop | Protects | Decides on | Reason codes | Rust site | In a sandboxed session | Cases |",
        "| --- | --- | --- | --- | --- | --- | ---: |",
    ]
    for name, stop in stops.items():
        codes = ", ".join(f"`{code}`" for code in stop["reason_codes"]) or "none"
        row = [
            f"`{name}`",
            _cell(stop["object"]),
            stop["fires_on"],
            codes,
            f"`{_cell(stop['rust_site'])}`",
            _cell(stop["contained_entry"]),
            str(len(by_stop[name])),
        ]
        lines.append("| " + " | ".join(row) + " |")
    lines += ["", "## Harmless neighbors and twins", ""]
    for name, stop in stops.items():
        neighbors = ", ".join(f"`{case}`" for case in stop["neighbors"]) or "none yet"
        lines += [f"### `{name}`", "", stop["summary"], "", f"- Neighbors (silent in a sandboxed session): {neighbors}"]
        if "no_code_reason" in stop:
            lines.append(f"- No reason code: {stop['no_code_reason']}")
        if "neighbor_owed" in stop:
            lines.append(f"- Neighbor owed: {stop['neighbor_owed']}")
        lines += [f"- Twins: {stop['no_twin_reason']}", ""]
    lines += [
        "## Cases",
        "",
        "| Case | Stop | Object | Decides on | Label | Twin |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for case_id, row in cases.items():
        if row.get("twin"):
            twin = f"`{row['twin']}`"
        elif row.get("is_twin"):
            twin = "is a twin"
        else:
            twin = "see the stop"
        cells = [f"`{case_id}`", f"`{row['stop']}`", _cell(row["object"]), row["fires_on"], row["label"], twin]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"
