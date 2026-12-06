"""Typed review facts produced by the Rust hook edge."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TypedDict, TypeGuard


class ReviewPayloadFacts(TypedDict):
    is_command: bool
    tool_name: str
    launch_target: str
    artifact_id: str
    connector_candidate: bool
    receipt_only: bool
    package_review_reason: str | None


def _is_review_payload_facts(facts: object) -> TypeGuard[ReviewPayloadFacts]:
    return (
        isinstance(facts, dict)
        and set(facts) == ReviewPayloadFacts.__required_keys__
        and all(isinstance(facts[key], bool) for key in ("is_command", "connector_candidate", "receipt_only"))
        and all(isinstance(facts[key], str) and facts[key] for key in ("tool_name", "launch_target", "artifact_id"))
        and isinstance(facts["package_review_reason"], str | None)
    )


def review_payload_facts(evidence: Mapping[str, object] | None) -> ReviewPayloadFacts | None:
    facts = evidence.get("payload_facts") if evidence is not None else None
    return facts if _is_review_payload_facts(facts) else None
