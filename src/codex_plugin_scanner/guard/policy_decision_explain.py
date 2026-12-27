"""Load trusted local facts for the native read-only receipt explanation."""

from __future__ import annotations

from dataclasses import asdict
from typing import cast

from .business_policy_document_import import read_business_document_for_store
from .native_context import _native_runtime_status_memo
from .native_policy_document import NativePolicyDocumentError, policy_query
from .native_policy_snapshot_constants import NativePolicySnapshotError
from .policy_decision_engine import PolicyEventError
from .policy_document import GuardPolicyDocument
from .policy_document_io import build_policy_document_from_rows
from .policy_document_types import PolicyCompilationError
from .policy_document_yaml import PolicyDocumentError
from .store import GuardStore

FEATURE = "policy-receipt-explanation-v1"
ACTIVE_POLICY_ERRORS = (
    NativePolicyDocumentError,
    NativePolicySnapshotError,
    PolicyCompilationError,
    PolicyDocumentError,
    PolicyEventError,
    TypeError,
    ValueError,
)
_EFFECTS = ("default", "allow", "block")
_OUTAGE_NOTES = ("receipt_not_evaluable", "business_rules_not_evaluated_locally")
_SCOPE_NOTE = "publisher_and_workspace_scopes_not_replayed"
_RECEIPT_FIELDS = ("harness", "artifact_id", "policy_decision", "timestamp")


def active_policy_document(store: GuardStore) -> GuardPolicyDocument:
    """The policy Live on this device: the business source when installed, otherwise the local rows."""
    return read_business_document_for_store(store) or build_policy_document_from_rows(
        store.list_policy_decisions(), include_provenance=True
    )


def _unevaluable(receipt: dict[str, object], *, receipt_id: str | None) -> dict[str, object]:
    """The unchanged public outage envelope, without guessing a decision."""
    if receipt_id is None:
        return {
            "rule_id": None,
            "effect": "default",
            "description": None,
            "evaluated_against": "current_policy",
            "note": "receipt_not_evaluable",
        }
    return {
        "decisionId": receipt_id,
        "receipt": {
            "harness": receipt.get("harness"),
            "artifactId": receipt.get("artifact_id"),
            "recordedDecision": receipt.get("policy_decision"),
            "timestamp": receipt.get("timestamp"),
        },
        "evaluatedAgainst": "current_policy",
        "note": "receipt_not_evaluable",
    }


def _object(value: object) -> dict[str, object]:
    return cast(dict[str, object], value) if isinstance(value, dict) else {}


def _nullable_strings(value: dict[str, object], *keys: str) -> bool:
    return all(key in value and (value[key] is None or isinstance(value[key], str)) for key in keys)


def _valid_candidate(value: object) -> bool:
    item = _object(value)
    return (
        isinstance(item.get("ruleId"), str)
        and isinstance(item.get("state"), str)
        and type(item.get("rowIndex")) is int
        and _nullable_strings(item, "reason")
    )


def _valid_decision(value: object) -> bool:
    decision = _object(value)
    candidates = decision.get("candidates")
    ties = decision.get("tiedRuleIds")
    document = _object(decision.get("document"))
    return (
        decision.get("effect") in _EFFECTS
        and _nullable_strings(decision, "ruleId")
        and isinstance(decision.get("ambiguous"), bool)
        and isinstance(decision.get("matchLimitExceeded"), bool)
        and isinstance(ties, list)
        and all(isinstance(item, str) for item in cast(list[object], ties))
        and isinstance(candidates, list)
        and all(_valid_candidate(item) for item in cast(list[object], candidates))
        and _nullable_strings(_object(decision.get("lookup")), "artifactId", "familyKey", "at")
        and isinstance(document.get("id"), str)
        and isinstance(document.get("digest"), str)
    )


def _valid_summary(answer: dict[str, object]) -> bool:
    note = answer.get("note")
    if note in _OUTAGE_NOTES:
        return (
            answer.get("effect") == "default"
            and _nullable_strings(answer, "rule_id", "description")
            and answer["rule_id"] is None
            and answer["description"] is None
            and "ambiguous" not in answer
            and "policy_digest" not in answer
        )
    return (
        ("note" not in answer or note == _SCOPE_NOTE)
        and answer.get("effect") in _EFFECTS
        and _nullable_strings(answer, "rule_id", "description")
        and isinstance(answer.get("ambiguous"), bool)
        and isinstance(answer.get("policy_digest"), str)
    )


def _explain(store: GuardStore, receipt: dict[str, object], receipt_id: str | None) -> dict[str, object]:
    status = _native_runtime_status_memo()
    if status.compatible and status.capabilities is not None and FEATURE not in status.capabilities.features:
        # Negotiate before making a request. Do not retry native refusals through the old path.
        from . import policy_receipt_explain_legacy as legacy

        if receipt_id is None:
            return legacy.matched_rule_for_receipt(store, receipt)
        return legacy.explain_receipt_decision(store, receipt_id, receipt)
    try:
        try:
            document = asdict(active_policy_document(store))
        except ACTIVE_POLICY_ERRORS:
            document = None
        result: object = policy_query(
            "receipt_explain",
            {
                "receipt": {key: receipt.get(key) for key in _RECEIPT_FIELDS},
                "receipt_id": receipt_id,
                "summary": receipt_id is None,
                "document": document,
            },
        )
        if isinstance(result, dict):
            answer = cast(dict[str, object], result)
            expected = _unevaluable(receipt, receipt_id=receipt_id)
            if receipt_id is None:
                if answer.get("evaluated_against") == expected["evaluated_against"] and _valid_summary(answer):
                    return answer
            elif (
                answer.get("decisionId") == receipt_id
                and answer.get("receipt") == expected["receipt"]
                and answer.get("evaluatedAgainst") == expected["evaluatedAgainst"]
            ):
                note = answer.get("note")
                if "decision" in answer:
                    if ("note" not in answer or note == _SCOPE_NOTE) and _valid_decision(answer["decision"]):
                        return answer
                elif note in _OUTAGE_NOTES:
                    return answer
    except ACTIVE_POLICY_ERRORS:
        pass
    return _unevaluable(receipt, receipt_id=receipt_id)


def matched_rule_for_receipt(store: GuardStore, receipt: dict[str, object]) -> dict[str, object]:
    """Present the native matched-rule summary for a recorded event."""
    return _explain(store, receipt, None)


def explain_receipt_decision(store: GuardStore, receipt_id: str) -> dict[str, object] | None:
    """Present the native explanation, or None when that receipt does not exist."""
    receipt = store.get_receipt(receipt_id)
    return _explain(store, receipt, receipt_id) if receipt is not None else None
