from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import TypedDict, cast

from .trust_helpers import build_adapter_score, build_domain_score
from .trust_models import TrustDomainScore
from .trust_specs import INSTRUCTION_TRUST_SPEC

_RUBRIC_SHA256 = "6d716bb6aec72dea21ab3b5f180d2824b727c19f4b73ea8431d2c817bd082b2a"


class _Rule(TypedDict):
    id: str
    scores: list[int]
    rationales: tuple[str, str]
    evidence_limit: int


class _Rubric(TypedDict):
    schema: str
    terms: dict[str, tuple[str, ...]]
    operational_roles: list[str]
    operational_kinds: list[str]
    adapters: list[_Rule]


@lru_cache(maxsize=1)
def _rubric() -> _Rubric:
    path = files("codex_plugin_scanner").joinpath("guard/contracts/data/trust/instruction-rubric.v1.json")
    with path.open("rb") as stream:
        raw = stream.read(16_385).replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != _RUBRIC_SHA256:
        raise ValueError("Bundled instruction trust rubric digest mismatch.")
    table = cast(_Rubric, json.loads(raw))
    if table["schema"] != "guard.instruction-trust-rubric.v1" or [row["id"] for row in table["adapters"]] != [
        adapter.adapter_id for adapter in INSTRUCTION_TRUST_SPEC.adapters
    ]:
        raise ValueError("Invalid instruction trust rubric.")
    return table


@dataclass(frozen=True, slots=True)
class InstructionTrustInput:
    text: str
    is_json_object: bool
    role: str
    item_kind: str


def instruction_trust_input(path: Path, *, role: str, item_kind: str) -> InstructionTrustInput | None:
    try:
        content = path.read_text(encoding="utf-8")
    except OSError:
        return None
    text = content.strip()
    if not text:
        return None
    # Keep the existing Python JSON grammar (including duplicate keys and
    # non-finite constants); the predicate is a parse fact, not a trust score.
    json_object = path.suffix.lower() == ".json" and _is_valid_json(text)
    return InstructionTrustInput(content, json_object, role, item_kind)


def build_instruction_domain(
    path: Path,
    *,
    role: str,
    item_kind: str,
) -> TrustDomainScore | None:
    facts = instruction_trust_input(path, role=role, item_kind=item_kind)
    return legacy_instruction_domain(facts) if facts is not None else None


def legacy_instruction_domain(facts: InstructionTrustInput) -> TrustDomainScore:
    """Compatibility for an older runtime and inputs above the native wire cap."""
    table = _rubric()
    content, role, item_kind = facts.text, facts.role, facts.item_kind
    lines = tuple(line.strip() for line in content.splitlines() if line.strip())
    text_lower = content.strip().lower()
    headings = tuple(line for line in lines if line.startswith("#"))
    matched = {name: _matched_terms(text_lower, terms) for name, terms in table["terms"].items()}
    scope, boundary, capability, secret, governance, provenance = (
        matched[name] for name in ("scope", "boundary", "capability", "secret", "governance", "provenance")
    )
    if ("http://" in text_lower or "https://" in text_lower) and "url" not in provenance:
        provenance.append("url")

    line_bucket = min(3, len(lines) // 2)
    structure_index = int(facts.is_json_object) * 8 + line_bucket * 2 + int(bool(headings))
    safety_terms = bool(capability or secret)
    indices = (
        structure_index,
        min(3, len(scope)),
        int(bool(boundary)) * 2 + int(safety_terms),
        min(3, len(governance)),
        min(3, len(provenance)),
    )
    operational = role in table["operational_roles"] or item_kind in table["operational_kinds"]
    scores = [row["scores"][index] for row, index in zip(table["adapters"], indices, strict=True)]
    positive = (scores[0] >= 80, bool(scope), bool(boundary) or safety_terms, bool(governance), bool(provenance))
    evidence = (headings or lines, scope, boundary + capability + secret, governance, provenance)
    applicability = (True, True, operational, True, True)
    adapters = tuple(
        build_adapter_score(
            spec,
            component_scores={"score": float(score)} if applies else None,
            rationales={"score": row["rationales"][int(affirmative)]},
            evidence={"score": tuple(terms[: row["evidence_limit"]])},
            applicable=applies,
        )
        for spec, row, score, affirmative, terms, applies in zip(
            INSTRUCTION_TRUST_SPEC.adapters, table["adapters"], scores, positive, evidence, applicability, strict=True
        )
    )
    return build_domain_score(domain="instructions", spec=INSTRUCTION_TRUST_SPEC, adapters=adapters)


def _is_valid_json(text: str) -> bool:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return False
    return isinstance(payload, dict)


def _matched_terms(text: str, terms: tuple[str, ...]) -> list[str]:
    matches: list[str] = []
    for term in terms:
        if _term_matches(text, term):
            matches.append(term)
    return matches


def _term_matches(text: str, term: str) -> bool:
    if " " in term or "-" in term:
        return term in text
    pattern = rf"\b{re.escape(term)}\b"
    return re.search(pattern, text) is not None
