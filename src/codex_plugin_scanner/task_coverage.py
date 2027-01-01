"""Compare task observations only where existing receipts establish coverage."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from typing import cast

from .capability_snapshot import json_hash, public_observation, valid_snapshot
from .mcp_stdio_capabilities import MCP_PROTOCOL_VERSIONS

TASK_LABEL = "capability:tasks"
_STDIO_LABEL = "transport:stdio"
_MAX_ROWS = 4096
_MAX_BYTES = 512 * 1024
_DIGEST = re.compile(r"[a-f0-9]{64}")
_BEHAVIOR_FIELDS = {
    "type",
    "producer",
    "scannerVersion",
    "rulesetVersion",
    "sourceRevision",
    "packageDigest",
    "surfaceDigest",
    "collectedAt",
    "expiresAt",
    "redactionState",
    "coverage",
    "verificationPass",
    "receipts",
    "evidenceHash",
}
_RECEIPT_FIELDS = {
    "name",
    "transport",
    "protocolVersion",
    "capabilities",
    "evidenceHash",
    "redacted",
    "timedOut",
    "exitCode",
    "capturedStdoutBytes",
    "capturedStderrBytes",
    "discoveryComplete",
    "toolInventorySha256",
}


def _mapping(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else {}


def _digest(value: object) -> bool:
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _bounded_public_record(value: object) -> bool:
    # A receipt's digest binds existing public evidence fields. Refuse excessive
    # or non-JSON input before hashing; never stringify arbitrary objects.
    stack = [(value, 0)]
    rows, size = _MAX_ROWS, _MAX_BYTES
    while stack:
        item, depth = stack.pop()
        rows -= 1
        size -= 8
        if rows < 0 or size < 0 or depth > 16:
            return False
        if isinstance(item, str):
            # json_hash uses ASCII JSON: a supplementary scalar escapes as
            # two surrogate code units (12 bytes), not six. Keep the existing
            # conservative six-byte bound for all other characters. Each
            # node's eight-byte debit also covers quotes and punctuation.
            size -= len(item) * 6
            if size < 0:
                return False
            if not item.isascii():
                size -= sum(6 for char in item if ord(char) > 0xFFFF)
        elif isinstance(item, dict):
            if len(item) * 2 + len(stack) > rows or not all(isinstance(key, str) for key in item):
                return False
            stack.extend((part, depth + 1) for pair in item.items() for part in pair)
        elif isinstance(item, list):
            if len(item) + len(stack) > rows:
                return False
            stack.extend((part, depth + 1) for part in item)
        elif type(item) is int:
            if item.bit_length() > 64:
                return False
            size -= len(str(item))
        elif type(item) is float:
            if not math.isfinite(item):
                return False
            size -= len(repr(item))
        elif item is not None and type(item) is not bool:
            return False
        if size < 0:
            return False
    return True


def _consistent_behavior(entry: Mapping[str, object], artifact: Mapping[str, object]) -> bool:
    if (
        entry.get("producer") != "plugin-scanner"
        or not all(isinstance(entry.get(name), str) and entry[name] for name in ("scannerVersion", "rulesetVersion"))
        or not isinstance(entry.get("coverage"), Mapping)
        or entry.get("redactionState") != "redacted"
        or entry.get("verificationPass") is not True
        or any(key not in entry or entry[key] != artifact.get(key) for key in ("sourceRevision", "packageDigest"))
        or entry.get("surfaceDigest") != artifact.get("surfaceDigest")
        or (entry.get("surfaceDigest") is not None and not _digest(entry["surfaceDigest"]))
        or not _digest(entry.get("evidenceHash"))
    ):
        return False
    body = {key: value for key, value in entry.items() if key != "evidenceHash"}
    return json_hash(body) == entry["evidenceHash"]


def task_absence_measured(
    snapshot: Mapping[str, object] | None,
    evidence: object,
    artifact: Mapping[str, object],
) -> bool:
    """An absent task label is measured only by complete November stdio receipts.

    These are consistency checks on existing report evidence, not authentication
    of an external reporter. Mixed or unmeasured sessions cannot prove absence.
    """
    if snapshot is None or not valid_snapshot(snapshot):
        return False
    observed = cast(list[str], snapshot["observed"])
    if TASK_LABEL in observed or _STDIO_LABEL not in observed:
        return False
    if not isinstance(evidence, list) or len(evidence) > _MAX_ROWS:
        return False
    behaviors: list[Mapping[str, object]] = []
    for raw_entry in evidence:
        entry = _mapping(raw_entry)
        if entry.get("type") == "static":
            continue
        if (
            entry.get("type") != "behavior"
            or len(entry) > len(_BEHAVIOR_FIELDS)
            or not entry.keys() <= _BEHAVIOR_FIELDS
        ):
            return False
        behaviors.append(entry)
    if not behaviors or not _bounded_public_record(behaviors):
        return False
    expected = {_STDIO_LABEL}
    count = 0
    for entry in behaviors:
        if not _consistent_behavior(entry, artifact):
            return False
        receipts = entry.get("receipts")
        if not isinstance(receipts, list) or not receipts or count + len(receipts) > _MAX_ROWS:
            return False
        count += len(receipts)
        for raw_receipt in receipts:
            receipt = _mapping(raw_receipt)
            capabilities = receipt.get("capabilities")
            if (
                not receipt.keys() <= _RECEIPT_FIELDS
                or receipt.get("name") is not None
                or receipt.get("transport") != "stdio"
                or receipt.get("protocolVersion") != MCP_PROTOCOL_VERSIONS[1]
                or receipt.get("discoveryComplete") is not True
                or receipt.get("timedOut") is not False
                or receipt.get("redacted") is not True
                or type(receipt.get("exitCode")) is not int
                or receipt["exitCode"] != 0
                or not _digest(receipt.get("evidenceHash"))
                or not isinstance(capabilities, list)
                or len(capabilities) > 10
                or "tasks" in capabilities
                or not all(
                    isinstance(value, str) and public_observation(f"capability:{value}") for value in capabilities
                )
            ):
                return False
            expected.update(f"capability:{value}" for value in capabilities)
    return count > 0 and observed == sorted(expected)


def _task_delta_coverage(positive: Mapping[str, object], absent: Mapping[str, object]) -> tuple[bool, bool]:
    """Return (known declaration delta, unknown observation) for one union label."""
    snapshot = _mapping(positive.get("capabilitySnapshot"))
    other = _mapping(absent.get("capabilitySnapshot"))
    if not valid_snapshot(snapshot) or not valid_snapshot(other):
        return False, True
    observed = cast(list[str], snapshot["observed"])
    declared = TASK_LABEL in cast(list[str], snapshot["declared"])
    if TASK_LABEL in cast(list[str], other["declared"]) or TASK_LABEL in cast(list[str], other["observed"]):
        # A union change cannot be supported if the other side retains the label.
        return False, True
    # A declaration-only change does not claim that a live task inventory was measured.
    if TASK_LABEL not in observed:
        return declared, not declared
    if _STDIO_LABEL not in observed:
        return declared, True
    return declared, not task_absence_measured(other, absent.get("evidence"), _mapping(absent.get("artifact")))


def _other_changes(reply: Mapping[str, object]) -> bool:
    now, old = _mapping(reply.get("current")), _mapping(reply.get("baseline"))
    caps = _mapping(reply.get("capabilities"))
    findings = _mapping(reply.get("findings"))
    return bool(
        caps.get("added")
        or caps.get("removed")
        or any(findings.values())
        or reply.get("scoreChange")
        or reply.get("mcpToolInventory") == "changed"
        or any(
            now.get(key) != old.get(key)
            for key in ("sourceRevision", "releaseVersion", "packageDigest", "artifactKind")
        )
    )


def project_task_comparison(
    reply: dict[str, object], current: Mapping[str, object], baseline: Mapping[str, object]
) -> dict[str, object]:
    """Withhold only unmeasured task deltas from the existing comparison result."""
    capabilities = _mapping(reply.get("capabilities"))
    added = cast(list[str], capabilities.get("added", []))
    removed = cast(list[str], capabilities.get("removed", []))
    if TASK_LABEL not in added and TASK_LABEL not in removed:
        return reply
    now, old = _mapping(current.get("universal")), _mapping(baseline.get("universal"))
    declared_added, unknown_added = _task_delta_coverage(now, old) if TASK_LABEL in added else (False, False)
    declared_removed, unknown_removed = _task_delta_coverage(old, now) if TASK_LABEL in removed else (False, False)
    if not unknown_added and not unknown_removed:
        return reply
    # Preserve one known declaration change even when the matching live
    # observation is unmeasured. The partial status/reason records that gap.
    result = {
        **reply,
        "capabilities": {
            "status": "unknown",
            "added": [label for label in added if not (unknown_added and not declared_added and label == TASK_LABEL)],
            "removed": [
                label for label in removed if not (unknown_removed and not declared_removed and label == TASK_LABEL)
            ],
        },
    }
    result.setdefault("reason", "task_coverage_unavailable")
    if not _other_changes(result):
        result["status"] = "unknown"
    return result
