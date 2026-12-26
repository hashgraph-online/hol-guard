"""Historical pre-native MCP driver query helpers, exercised only in regression tests.

They still use the actual bound resident transport so the original Rust protocol
vectors and old-driver projections remain executable. The shipped local archive
path has no lazy facts, tool/package answer rendering, or inline reply caller.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from codex_plugin_scanner.guard.native_mcp_proxy_decision import (
    _fail,
    _record_success,
    _round_trip,
)

MCP_PROXY_DECISION_FEATURE = "mcp-proxy-decision-v1"
MCP_PROXY_INLINE_APPROVAL_REPLY_FEATURE = "mcp-proxy-inline-approval-reply-v1"
MCP_SENSITIVE_READ_ARTIFACT_FEATURE = "mcp-sensitive-read-artifact-v1"
MCP_PROXY_PACKAGE_ANSWER_FEATURE = "mcp-proxy-package-answer-v1"
_MAX_NEED_ROUNDS = 4
Supplier = Callable[[Mapping[str, Any]], Mapping[str, object]]
_INLINE_APPROVAL_KINDS = frozenset({"allow", "denied", "fallthrough"})


def native_mcp_proxy_decide(
    query: Mapping[str, object],
    *,
    guard_home: Path,
    supply: Mapping[str, Supplier] | None = None,
    required_feature: str = MCP_PROXY_DECISION_FEATURE,
) -> dict[str, Any]:
    """Return the resident's payload for ``query``, resolving ``need`` replies."""

    current = dict(query)
    for _ in range(_MAX_NEED_ROUNDS):
        payload, _digest, _request_id = _round_trip(current, guard_home, required_feature)
        need = payload.get("need")
        if need is None:
            _record_success(guard_home)
            return payload
        supplier = (supply or {}).get(need) if isinstance(need, str) else None
        if supplier is None:
            # A caller-side gap, not a resident failure: it never trips the circuit.
            raise _fail("native_mcp_proxy_decision_need_unsupplied")
        current = {**current, **supplier(payload)}
    raise _fail("native_mcp_proxy_decision_need_loop")


def tool_facts(decision: Any) -> dict[str, object]:
    """The decision-relevant facts of one ``ToolCallDecision``."""

    return {
        "action": decision.action,
        "source": decision.source,
        "current_action": decision.current_action,
        "saved_action": decision.saved_action,
        "approval_reuse_status": decision.approval_reuse_status,
        "approval_reuse_reason_code": decision.approval_reuse_reason_code,
        "has_pending": decision.pending_approval_reuse_decision is not None,
    }


def package_facts(resolution: Any) -> dict[str, object]:
    """The decision-relevant facts of one package policy resolution."""

    return {
        "saved_policy_blocks": bool(resolution.saved_policy_blocks),
        "current_action": resolution.current_action,
        "policy_action": resolution.evaluation.policy_action,
        "has_pending": resolution.pending_approval_reuse_decision is not None,
    }


def cursor_fact(cursor: object) -> dict[str, object]:
    if cursor is None:
        return {"kind": "none"}
    if isinstance(cursor, str):
        return {"kind": "string", "value": cursor}
    return {"kind": "other"}


def native_package_answer(
    kind: str,
    *,
    tool_name: str,
    server_name: str,
    guard_home: Path,
    policy_action: str | None = None,
    package_request: bool = False,
    signals: Sequence[str] = (),
    evaluation: Mapping[str, object] | None = None,
) -> dict[str, Any]:
    """What a stopped package-lane call answers with, as the resident writes it.

    ``kind`` names the stop the precheck, compose or postclaim decided. A block
    answers with its message, payload, event label and receipt signals; a
    queued package request answers with its decision and the restatement its
    safe-alternative block carries. Anything else raises so the caller fails
    closed before it records a receipt.
    """

    query: dict[str, object] = {
        "check": "package_answer",
        "kind": kind,
        "tool_name": tool_name,
        "server_name": server_name,
        "package_request": package_request,
        "signals": list(signals),
    }
    if policy_action is not None:
        query["policy_action"] = policy_action
    if evaluation is not None:
        query["evaluation"] = dict(evaluation)
    payload = native_mcp_proxy_decide(
        query,
        guard_home=guard_home,
        required_feature=MCP_PROXY_PACKAGE_ANSWER_FEATURE,
    )
    if payload.get("kind") not in {"block", "queue"}:
        raise _fail("native_mcp_proxy_decision_payload_invalid")
    return payload


def native_inline_approval_reply(
    payload: object,
    *,
    tool_name: str,
    server_name: str,
    guard_home: Path,
) -> dict[str, Any]:
    """What the client's answer to one inline approval prompt means.

    The resident owns the classification and the block a refused or malformed
    answer produces, so the proxy reads neither a second time. It answers with
    the ``inline_approval`` fact the route consumes and, for a block, the
    decision source, event decision and reason that name it.
    """

    answer = native_mcp_proxy_decide(
        {
            "check": "inline_approval_reply",
            "payload": _inline_approval_payload(payload),
            "tool_name": tool_name,
            "server_name": server_name,
        },
        guard_home=guard_home,
        required_feature=MCP_PROXY_INLINE_APPROVAL_REPLY_FEATURE,
    )
    classified = answer.get("inline_approval")
    block = answer.get("block")
    if classified not in _INLINE_APPROVAL_KINDS or not _block_matches(classified, block):
        raise _fail("native_mcp_proxy_decision_payload_invalid")
    return {"inline_approval": classified, "block": block}


def _inline_approval_payload(result: object) -> Any:
    """The two fields the resident classifies an inline answer on.

    The client wrote the rest of the elicitation result, so forwarding it whole
    sends unbounded foreign data through the request digest: a ``_meta`` block
    or an integer wider than 64 bits round-trips differently on the resident's
    side and reads as a resident failure rather than the answer the user gave.
    Only ``action`` and ``content.decision`` decide anything, so only those are
    sent, each kept when it is the string the classifier reads and dropped
    otherwise -- which is the same answer the resident gave reading the field
    itself. A result that is not a mapping stays one the resident reads as
    invalid.
    """

    if not isinstance(result, Mapping):
        return None
    projected: dict[str, Any] = {}
    action = result.get("action")
    if isinstance(action, str):
        projected["action"] = action
    content = result.get("content")
    if isinstance(content, Mapping):
        decision = content.get("decision")
        projected["content"] = {"decision": decision} if isinstance(decision, str) else {}
    return projected


def _block_matches(classified: str, block: object) -> bool:
    """Whether the block agrees with the classification it arrived with.

    Only a denial carries a block, and a denial carries nothing else. Reading
    the two independently let an answer that classified as ``allow`` arrive
    beside a fully named denial block: the route would take the allow and drop
    the block. A classification and a block that disagree are no answer at all.
    """

    if classified != "denied":
        return block is None
    return isinstance(block, dict) and all(
        isinstance(block.get(field), str) for field in ("decision_source", "event_decision", "reason")
    )
