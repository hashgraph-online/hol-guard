"""Compatibility with verified older runtimes lacking receipt explanation."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import cast

from . import policy_decision_explain as bridge
from .business_policy_document_import import has_business_rules
from .policy_decision_engine import PolicyEvent, compile_local_rows, decide_rows, parse_event
from .policy_decision_explain import ACTIVE_POLICY_ERRORS, _unevaluable
from .policy_document import policy_document_digest
from .policy_document_types import CompiledPolicyRow
from .store import GuardStore

CONTEXT_NOT_RECORDED_NOTE = "publisher_and_workspace_scopes_not_replayed"


def _canonical_time(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _scoped_to_unrecorded_context(rows: tuple[CompiledPolicyRow, ...]) -> bool:
    return any(row.decision.scope in ("publisher", "workspace") for row in rows)


def receipt_event(receipt: dict[str, object]) -> PolicyEvent:
    harness = receipt.get("harness")
    artifact = receipt.get("artifact_id")
    return parse_event(
        {
            "harness": harness if isinstance(harness, str) else "",
            "artifact": artifact if isinstance(artifact, str) and artifact else None,
            "at": _canonical_time(receipt.get("timestamp")),
        }
    )


def matched_rule_for_receipt(store: GuardStore, receipt: dict[str, object]) -> dict[str, object]:
    """``{"rule_id", "effect", "description", ...}`` for the rule that decides this receipt's event now."""

    result = _unevaluable(receipt, receipt_id=None)
    _ = result.pop("note")
    try:
        document = bridge.active_policy_document(store)
        if has_business_rules(document):
            result["note"] = "business_rules_not_evaluated_locally"
            return result
        rows = compile_local_rows(document)
        decision = decide_rows(
            rows,
            receipt_event(receipt),
            now=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
    except ACTIVE_POLICY_ERRORS:
        result["note"] = "receipt_not_evaluable"
        return result
    if _scoped_to_unrecorded_context(rows):
        result["note"] = CONTEXT_NOT_RECORDED_NOTE
    rule_id = cast("str | None", decision["ruleId"])
    result["effect"] = decision["effect"]
    result["rule_id"] = rule_id
    result["ambiguous"] = decision["ambiguous"]
    result["policy_digest"] = policy_document_digest(document)
    if rule_id is not None:
        result["description"] = next((rule.description for rule in document.rules if rule.id == rule_id), None)
    return result


def explain_receipt_decision(store: GuardStore, receipt_id: str, receipt: dict[str, object]) -> dict[str, object]:
    payload = _unevaluable(receipt, receipt_id=receipt_id)
    _ = payload.pop("note")
    try:
        document = bridge.active_policy_document(store)
        if has_business_rules(document):
            payload["note"] = "business_rules_not_evaluated_locally"
            return payload
        rows = compile_local_rows(document)
        decision = decide_rows(
            rows,
            receipt_event(receipt),
            now=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
    except ACTIVE_POLICY_ERRORS:
        payload["note"] = "receipt_not_evaluable"
        return payload
    if _scoped_to_unrecorded_context(rows):
        payload["note"] = CONTEXT_NOT_RECORDED_NOTE
    decision["document"] = {"id": document.metadata.id, "digest": policy_document_digest(document)}
    payload["decision"] = decision
    return payload
