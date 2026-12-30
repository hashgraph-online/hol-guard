"""HCS-style plugin trust scoring from bounded local observations."""

from __future__ import annotations

import hashlib
import json
import time
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import TypedDict, cast

from typing_extensions import NotRequired

from .checks.manifest import load_manifest
from .checks.manifest_native import NativeManifestValidationError
from .guard.mdm.runtime_request import runtime_answer
from .models import CategoryResult
from .path_support import path_entry_exists
from .trust_helpers import build_adapter_score, build_domain_score, category_checks, check_percent, is_https_url
from .trust_models import TrustDomainScore
from .trust_specs import PLUGIN_SPEC_SHA256, PLUGIN_TRUST_SPEC

_FEATURE = "native-scanner-plugin-trust-rubric-v1"
_COMMAND = "scanner-plugin-trust-rubric"
_REQUEST_SCHEMA = "guard.scanner-plugin-trust-rubric-request.v1"
_RESULT_SCHEMA = "guard.scanner-plugin-trust-rubric-result.v1"
_RUBRIC_SHA256 = "9189f2342522f3ce78994ada8be717507de2d956fe1e0c0c43b7c0132eb55461"
_AXIS_SIZES = {"category": 2, "keywords": 4, "author": 2, "homepage": 2, "repository": 2}


class _Facts(TypedDict):
    checks: list[int]
    interface: bool
    marketplace: bool
    mcp: bool
    category: bool
    keywords: int
    author: bool
    homepage: bool
    repository: bool


class _Formula(TypedDict):
    kind: str
    # Metadata formulae have no check operands.
    terms: NotRequired[list[tuple[int, int]]]
    axes: NotRequired[list[str]]
    values: NotRequired[list[int]]


class _Adapter(TypedDict):
    id: str
    applicable: str | None
    formula: _Formula
    rationale: str


class _Rubric(TypedDict):
    schema: str
    checks: list[tuple[str, str]]
    adapters: list[_Adapter]


def _asset(filename: str) -> bytes:
    path = files("codex_plugin_scanner").joinpath(f"guard/contracts/data/trust/{filename}")
    with path.open("rb") as stream:
        data = stream.read(16_385)
    if len(data) > 16_384:
        raise ValueError("Plugin trust rubric exceeds bound.")
    return data.replace(b"\r\n", b"\n")


@lru_cache(maxsize=1)
def _rubric() -> tuple[_Rubric, str, str]:
    raw = _asset("plugin-rubric.v1.json")
    spec = _asset("plugin-baseline.v1.json")
    if hashlib.sha256(raw).hexdigest() != _RUBRIC_SHA256 or hashlib.sha256(spec).hexdigest() != PLUGIN_SPEC_SHA256:
        raise ValueError("Packaged plugin trust rubric digest mismatch.")
    table = cast(_Rubric, json.loads(raw))
    checks, adapters = table["checks"], table["adapters"]
    if (
        table["schema"] != "guard.plugin-trust-rubric.v1"
        or len(checks) != 23
        or len({tuple(check) for check in checks}) != 23
        or [row["id"] for row in adapters] != [row.adapter_id for row in PLUGIN_TRUST_SPEC.adapters]
    ):
        raise ValueError("Invalid plugin trust rubric.")
    return table, _RUBRIC_SHA256, PLUGIN_SPEC_SHA256


def _observe(plugin_dir: Path, categories: tuple[CategoryResult, ...], table: _Rubric) -> _Facts:
    manifest = load_manifest(plugin_dir)
    manifest = manifest if isinstance(manifest, dict) else {}
    interface = manifest.get("interface")
    interface_map = interface if isinstance(interface, dict) else {}
    raw_author = manifest.get("author")
    author = raw_author if isinstance(raw_author, dict) else {}
    name = author.get("name")
    category = interface_map.get("category")
    homepage, repository = manifest.get("homepage"), manifest.get("repository")
    keywords = manifest.get("keywords")
    groups = {group: category_checks(categories, group) for group, _ in table["checks"]}
    return {
        "checks": [round(check_percent(groups[group], check) * 100) for group, check in table["checks"]],
        "interface": "interface" in manifest,
        "marketplace": (plugin_dir / "marketplace.json").exists(),
        "mcp": path_entry_exists(plugin_dir / ".mcp.json"),
        "category": isinstance(category, str) and bool(category),
        "keywords": min(3, len(keywords)) if isinstance(keywords, list) else 0,
        "author": isinstance(name, str) and bool(name),
        "homepage": is_https_url(homepage if isinstance(homepage, str) else None),
        "repository": is_https_url(repository if isinstance(repository, str) else None),
    }


def _compat_scores(table: _Rubric, facts: _Facts) -> list[float | None]:
    """Interpret the shared declaration for standalone/prior runtimes and bind selected results."""
    flags = {"interface": facts["interface"], "marketplace": facts["marketplace"], "mcp": facts["mcp"]}
    scores: list[float | None] = []
    for row in table["adapters"]:
        applicable = row["applicable"]
        if applicable is not None and not flags[applicable]:
            scores.append(None)
            continue
        formula = row["formula"]
        kind = formula["kind"]
        if kind == "checks":
            score = 0.0
            for index, weight in formula.get("terms", []):
                score += facts["checks"][index] / 100 * (weight / 100)
        else:
            observations = {
                "category": int(facts["category"]),
                "keywords": facts["keywords"],
                "author": int(facts["author"]),
                "homepage": int(facts["homepage"]),
                "repository": int(facts["repository"]),
            }
            index = 0
            for axis in formula.get("axes", []):
                index = index * _AXIS_SIZES[axis] + observations[axis]
            score = float(formula.get("values", [])[index])
        scores.append(score)
    return scores


def _native_scores(table: _Rubric, facts: _Facts, rubric_sha: str, spec_sha: str) -> list[float | None]:
    expected = _compat_scores(table, facts)
    wire = json.dumps(
        {"schema": _REQUEST_SCHEMA, "rubric_sha256": rubric_sha, "spec_sha256": spec_sha, "facts": facts},
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
    )
    dispatched = False

    def mark_dispatched() -> None:
        nonlocal dispatched
        dispatched = True

    reply = runtime_answer(
        _FEATURE,
        _COMMAND,
        wire,
        output_limit=4096,
        deadline=time.monotonic() + 5.0,
        on_dispatch=mark_dispatched,
        bounded_input=True,
    )
    if reply is None and not dispatched:
        return expected
    if (
        not dispatched
        or reply is None
        or set(reply) != {"schema", "request_sha256", "scores"}
        or reply["schema"] != _RESULT_SCHEMA
        or reply["request_sha256"] != hashlib.sha256(wire.encode("ascii")).hexdigest()
        or not isinstance(reply["scores"], list)
        or len(reply["scores"]) != len(expected)
    ):
        raise NativeManifestValidationError("Invalid native plugin trust rubric result.")
    scores: list[float | None] = []
    for value, observed in zip(reply["scores"], expected, strict=True):
        if observed is None and value is None:
            scores.append(None)
        elif (
            observed is not None
            and isinstance(value, (float, int))
            and not isinstance(value, bool)
            and 0 <= value <= 101
            and float(value) == observed
        ):
            scores.append(float(value))
        else:
            raise NativeManifestValidationError("Invalid native plugin trust rubric score.")
    return scores


def build_plugin_domain(plugin_dir: Path, categories: tuple[CategoryResult, ...]) -> TrustDomainScore:
    table, rubric_sha, spec_sha = _rubric()
    facts = _observe(plugin_dir, categories, table)
    scores = _native_scores(table, facts, rubric_sha, spec_sha)
    adapters = tuple(
        build_adapter_score(
            spec,
            component_scores={"score": score} if score is not None else None,
            rationales={"score": row["rationale"]},
            applicable=score is not None,
        )
        for spec, row, score in zip(PLUGIN_TRUST_SPEC.adapters, table["adapters"], scores, strict=True)
    )
    return build_domain_score(domain="plugin", spec=PLUGIN_TRUST_SPEC, adapters=adapters)
