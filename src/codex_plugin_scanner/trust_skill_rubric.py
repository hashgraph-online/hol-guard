"""Bounded report-only skill trust observations and shared rubric scoring."""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from typing import TypedDict, cast

from .guard.mdm.runtime_request import runtime_answer
from .trust_rubric_transport import RubricProtocol, project_scores
from .trust_specs import SKILL_SPEC_SHA256, SKILL_TRUST_SPEC, read_trust_asset

_FEATURE = "native-scanner-skill-trust-rubric-v1"
_COMMAND = "scanner-skill-trust-rubric"
_REQUEST_SCHEMA = "guard.scanner-skill-trust-rubric-request.v1"
_RESULT_SCHEMA = "guard.scanner-skill-trust-rubric-result.v1"
_RUBRIC_SHA256 = "e9730fe1bea3580f34867e5b8801b0dc14f69752e8e296e471461862fc200c3b"


class SkillFacts(TypedDict):
    manifest_valid: bool
    homepage: bool
    repository: bool
    commit: bool
    description_length: float
    tags: int
    language: bool
    upvotes: int
    cisco_enabled: bool
    cisco_counts: list[int]


class SkillAdapter(TypedDict):
    id: str
    scores: list[int | None]
    rationales: list[str]


class SkillRubric(TypedDict):
    schema: str
    description_thresholds: list[int]
    cisco_weights: list[int]
    adapters: list[SkillAdapter]


@lru_cache(maxsize=1)
def skill_rubric() -> SkillRubric:
    raw = read_trust_asset("skill-rubric.v1.json")
    spec = read_trust_asset("skill-baseline.v1.json")
    if hashlib.sha256(raw).hexdigest() != _RUBRIC_SHA256 or hashlib.sha256(spec).hexdigest() != SKILL_SPEC_SHA256:
        raise ValueError("Packaged skill trust rubric digest mismatch.")
    table = cast(SkillRubric, json.loads(raw))
    if table["schema"] != "guard.skill-trust-rubric.v1" or [row["id"] for row in table["adapters"]] != [
        adapter.adapter_id for adapter in SKILL_TRUST_SPEC.adapters
    ]:
        raise ValueError("Invalid skill trust rubric.")
    return table


def compat_scores(table: SkillRubric, facts: SkillFacts) -> list[int | None]:
    description = sum(facts["description_length"] >= threshold for threshold in table["description_thresholds"])
    indices = (
        0,
        0,
        0,
        int(facts["manifest_valid"]),
        0,
        int(facts["homepage"]) * 2 + int(facts["repository"]),
        description,
        facts["tags"] * 2 + int(facts["language"]),
        int(facts["repository"]) * 2 + int(facts["commit"]),
        facts["upvotes"],
        0,
        0,
    )
    penalty = sum(count * weight for count, weight in zip(facts["cisco_counts"], table["cisco_weights"], strict=True))
    cisco_score = max(0, 100 - penalty) if facts["cisco_enabled"] else None
    return [
        cisco_score if row["id"] == "safety.cisco-scan" else row["scores"][index]
        for row, index in zip(table["adapters"], indices, strict=True)
    ]


_PROTOCOL = RubricProtocol(
    "skill", _FEATURE, _COMMAND, _REQUEST_SCHEMA, _RESULT_SCHEMA, _RUBRIC_SHA256, SKILL_SPEC_SHA256, 100
)


def native_scores(table: SkillRubric, facts: SkillFacts) -> list[int | None]:
    """Use the selected scorer; the same bounded declaration binds its reply."""
    return project_scores(_PROTOCOL, facts, compat_scores(table, facts), runtime_answer)
