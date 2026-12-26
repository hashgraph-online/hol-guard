"""Validate only the public scanner release-diff contract at the native boundary."""

from __future__ import annotations

from typing import cast

_SCHEMA = "release-diff.v1"
_STATUS = ("unknown", "unchanged", "changed")
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_IDENTITIES = ("sourceRevision", "releaseVersion", "packageDigest")


def _object(value: object, keys: set[str]) -> dict[str, object] | None:
    if not isinstance(value, dict):
        return None
    result = cast(dict[str, object], value)
    return result if set(result) == keys else None


def _string_or_none(value: object) -> bool:
    return value is None or isinstance(value, str)


def _nonempty(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def _integer(value: object, minimum: int, maximum: int | None = None) -> bool:
    return type(value) is int and value >= minimum and (maximum is None or value <= maximum)


def _artifact(value: object) -> bool:
    artifact = _object(value, {*_IDENTITIES, "artifactKind", "securityScore"})
    return (
        artifact is not None
        and all(_string_or_none(artifact[key]) for key in _IDENTITIES)
        and artifact["artifactKind"] in ("plugin", "repository", None)
        and (artifact["securityScore"] is None or _integer(artifact["securityScore"], 0, 100))
    )


def _finding(value: object, *, movement: bool) -> bool:
    keys = {"ruleId", "filePath", "lineNumber"}
    row = _object(value, keys | ({"from", "to"} if movement else {"severity", "count"}))
    if (
        row is None
        or not _nonempty(row["ruleId"])
        or not _string_or_none(row["filePath"])
        or (row["lineNumber"] is not None and not _integer(row["lineNumber"], 1))
    ):
        return False
    if not movement:
        return row["severity"] in _SEVERITIES and _integer(row["count"], 1)
    for name in ("from", "to"):
        scores = row[name]
        if not isinstance(scores, dict):
            return False
        mapping = cast(dict[str, object], scores)
        if not mapping or not all(_nonempty(label) and _integer(count, 1) for label, count in mapping.items()):
            return False
    return True


def _findings(value: object) -> bool:
    findings = _object(value, {"new", "resolved", "severityChanged"})
    if findings is None:
        return False
    for name, value in findings.items():
        if not isinstance(value, list) or not all(
            _finding(row, movement=name == "severityChanged") for row in cast(list[object], value)
        ):
            return False
    return True


def _capabilities(value: object) -> bool:
    capabilities = _object(value, {"status", "added", "removed"})
    if capabilities is None or capabilities["status"] not in ("unknown", "compared"):
        return False
    for name in ("added", "removed"):
        rows = capabilities[name]
        if not isinstance(rows, list) or not all(_nonempty(row) for row in cast(list[object], rows)):
            return False
    return True


def valid_reply(reply: dict[str, object]) -> bool:
    return (
        set(reply) - {"reason"}
        == {
            "schemaVersion",
            "status",
            "comparable",
            "current",
            "baseline",
            "scoreChange",
            "findings",
            "capabilities",
            "mcpToolInventory",
        }
        and reply["schemaVersion"] == _SCHEMA
        and reply["status"] in _STATUS
        and reply["mcpToolInventory"] in _STATUS
        and isinstance(reply["comparable"], bool)
        and ("reason" not in reply or _nonempty(reply["reason"]))
        and _artifact(reply["current"])
        and _artifact(reply["baseline"])
        and (reply["scoreChange"] is None or _integer(reply["scoreChange"], -100, 100))
        and _findings(reply["findings"])
        and _capabilities(reply["capabilities"])
    )
