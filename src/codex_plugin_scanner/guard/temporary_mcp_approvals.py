"""Bounded approvals for routine browser MCP capabilities.

The native runtime decides which grants a filed browser intent may carry, and
for one pick, the selector it is filed under and when it runs out. Python only
ships the filed intent and records the answer.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .models import PolicyDecision
from .native_runner_authority import NativeRunnerAuthorityError, native_runner_authority

_LOGGER = logging.getLogger(__name__)
_KIND: Final = "temporary_mcp_grant"
_BATCH: Final = 256
_SELECTION_FIELDS: Final = (
    "target",
    "duration",
    "expires_at",
    "server_name",
    "server_identity_hash",
    "category",
    "artifact_id",
)


@dataclass(frozen=True, slots=True)
class TemporaryMcpGrantSelection:
    target: str
    duration: str
    expires_at: str | None
    server_name: str
    server_identity_hash: str
    category: str
    artifact_id: str


def temporary_mcp_approval_payload(
    request: Mapping[str, object], *, guard_home: Path | None = None
) -> dict[str, object] | None:
    return temporary_mcp_approval_payloads([request], guard_home=guard_home)[0]


def temporary_mcp_approval_payloads(
    requests: Sequence[Mapping[str, object]], *, guard_home: Path | None = None
) -> list[dict[str, object] | None]:
    """The grant each request's card may offer, in order."""

    return [hints.get("temporary_mcp_approval") for hints in temporary_mcp_offer_hints(requests, guard_home=guard_home)]


def temporary_mcp_offer_hints(
    requests: Sequence[Mapping[str, object]], *, guard_home: Path | None = None
) -> list[dict[str, dict[str, object]]]:
    """What the approval card may offer for each request, in order.

    ``temporary_mcp_approval`` names the grants a pick may carry and
    ``browser_site_deny`` the "Block on this site" choices. A request that
    files no browser intent can carry neither, so it is answered without a
    round-trip. A resident that cannot answer offers nothing: the request
    keeps its once-only choices.
    """

    answers: list[dict[str, dict[str, object]]] = [{} for _ in requests]
    asking = [index for index, request in enumerate(requests) if isinstance(request.get("browser_intent"), Mapping)]
    for start in range(0, len(asking), _BATCH):
        batch = asking[start : start + _BATCH]
        try:
            payload = native_runner_authority(
                _KIND,
                {"browser_intents": [requests[index]["browser_intent"] for index in batch]},
                guard_home=guard_home,
            )
        except NativeRunnerAuthorityError as error:
            _LOGGER.warning("Temporary MCP grant offers unavailable for %d request(s): %s", len(batch), error)
            continue
        approvals = payload.get("approvals")
        if not isinstance(approvals, list) or len(approvals) != len(batch):
            _LOGGER.warning("Temporary MCP grant offers malformed for %d request(s)", len(batch))
            continue
        denials = payload.get("site_denials")
        if not isinstance(denials, list) or len(denials) != len(batch):
            denials = [None] * len(batch)
        for index, approval, denial in zip(batch, approvals, denials, strict=True):
            if isinstance(approval, dict):
                answers[index]["temporary_mcp_approval"] = approval
            if isinstance(denial, dict):
                answers[index]["browser_site_deny"] = denial
    return answers


def parse_temporary_mcp_grant_selection(
    request: Mapping[str, object],
    *,
    target: object,
    duration: object,
    now: str,
    guard_home: Path | None = None,
) -> TemporaryMcpGrantSelection:
    """The resident's answer for one pick; a pick it refuses raises its code."""

    artifact_id = request.get("artifact_id")
    artifact_hash = request.get("artifact_hash")
    payload = native_runner_authority(
        _KIND,
        {
            "browser_intent": request.get("browser_intent"),
            "selection": {
                "target": target,
                "duration": duration,
                "now": now,
                "artifact_id": artifact_id if isinstance(artifact_id, str) else "",
                "artifact_hash": artifact_hash if isinstance(artifact_hash, str) else "",
            },
        },
        guard_home=guard_home,
    )
    refusal = payload.get("refusal")
    if isinstance(refusal, str) and refusal:
        raise ValueError(refusal)
    selection = payload.get("selection")
    values = [selection.get(key) for key in _SELECTION_FIELDS] if isinstance(selection, dict) else []
    # Only the durable "always" pick may come back with a null expiry; every other pick expires.
    durable = len(values) == len(_SELECTION_FIELDS) and values[1] == "always"
    required = [value for index, value in enumerate(values) if not (durable and index == 2 and value is None)]
    if len(values) != len(_SELECTION_FIELDS) or not all(isinstance(value, str) and value for value in required):
        raise NativeRunnerAuthorityError("native_temporary_mcp_grant_invalid")
    target_text, duration_text, expires_at, server_name, server_identity_hash, category, picked_id = values
    return TemporaryMcpGrantSelection(
        target=str(target_text),
        duration=str(duration_text),
        expires_at=None if expires_at is None else str(expires_at),
        server_name=str(server_name),
        server_identity_hash=str(server_identity_hash),
        category=str(category),
        artifact_id=str(picked_id),
    )


def temporary_mcp_grant_decision(
    *,
    harness: str,
    selection: TemporaryMcpGrantSelection,
    reason: str | None,
) -> PolicyDecision:
    return PolicyDecision(
        harness=harness,
        scope="artifact",
        action="allow",
        artifact_id=selection.artifact_id,
        reason=reason,
        source="approval-gate",
        expires_at=selection.expires_at,
    )
