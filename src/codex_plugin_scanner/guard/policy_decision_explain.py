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
                if (
                    answer.get("evaluated_against") == expected["evaluated_against"]
                    and "rule_id" in answer
                    and "description" in answer
                    and answer.get("effect") in ("default", "allow", "block")
                    and ("note" in answer or isinstance(answer.get("ambiguous"), bool))
                ):
                    return answer
            elif (
                answer.get("decisionId") == receipt_id
                and answer.get("receipt") == expected["receipt"]
                and answer.get("evaluatedAgainst") == expected["evaluatedAgainst"]
                and (isinstance(answer.get("note"), str) or isinstance(answer.get("decision"), dict))
            ):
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
