"""Conservative resident-projection admission using only bounded SQL aggregates.

The old Python projection has no resident-frame-size constraint. Select it
before the first plan for large or noncanonical rows, including a possible
large optional source-context response. Never inspect or copy row contents
here, and never use this probe to decide policy authority.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping

# Both resident client/server cap replies at 2 MiB; the store digest caps its
# canonical request at 4 MiB. Reserve framing/state space and bound JSON's
# worst-case escaping (six ASCII bytes per stored byte).
_BUDGET = 2 * 1024 * 1024 - 128 * 1024
_MAX_ROWS = 1024
_MAX_CONTEXT_ROWS = 4096
_MAX_CONTEXT_READ_BYTES = 16 * 1024 * 1024
_ROW_FIXED = 2048
_ESCAPE = 6
_BASE_TEXT = ("harness", "scope", "action", "source", "updated_at")
_OPTIONAL_TEXT = (
    "artifact_id",
    "artifact_hash",
    "workspace",
    "publisher",
    "reason",
    "owner",
    "expires_at",
    "integrity_key_id",
    "signed_at",
    "payload_hash",
    "payload_mac",
)
_DOCUMENT = (
    "policy_document_schema_version",
    "policy_document_id",
    "policy_document_digest",
    "policy_rule_id",
    "policy_provenance_json",
)
_OPTIONAL_INT = ("integrity_version", "integrity_generation")
# Exactly the potentially emitted text sources of native context_from_rows and
# approval_command. The largest source row's combined width bounds each of
# the five context strings; add a fixed margin for generated labels.
_CONTEXT_TABLES = {
    "runtime_receipts": (
        "receipt_id",
        "artifact_name",
        "capabilities_summary",
        "provenance_summary",
        "source_scope",
        "scanner_evidence_json",
        "artifact_id",
        "harness",
        "artifact_hash",
        "timestamp",
        "approval_request_id",
    ),
    "artifact_inventory": ("artifact_name", "launch_command", "source_scope", "harness", "artifact_id"),
    "approval_requests": (
        "trigger_summary",
        "launch_target",
        "artifact_name",
        "launch_summary",
        "workspace",
        "request_id",
        "resolved_at",
        "resolution_scope",
        "resolution_action",
        "harness",
        "artifact_id",
        "artifact_hash",
    ),
}


def _width(fields: tuple[str, ...]) -> str:
    return " + ".join(f"coalesce(length(cast({field} as blob)),0)" for field in fields)


def _type_error(required: tuple[str, ...], optional: tuple[str, ...], integers: tuple[str, ...] = ()) -> str:
    terms = [f"typeof({field}) != 'text'" for field in required]
    terms.extend(f"typeof({field}) not in ('text','null')" for field in optional)
    terms.extend(f"typeof({field}) not in ('integer','null')" for field in integers)
    return " or ".join(terms)


def _aggregate(
    connection: sqlite3.Connection,
    *,
    table: str,
    fields: tuple[str, ...],
    type_error: str,
    predicate: str,
    params: tuple[object, ...],
    limit: int,
) -> tuple[int, int, int, int]:
    # Table/field/predicate fragments are fixed above; selector values are
    # bound, and each inner scan is capped before aggregation. A result over
    # the cap is not an estimate: it selects the old route without native work.
    row = connection.execute(
        f"select count(*), coalesce(sum(width),0), coalesce(max(width),0), coalesce(max(bad),0)"
        f" from (select {_width(fields)} as width, case when {type_error} then 1 else 0 end as bad"
        f" from {table} {predicate} limit ?)",
        (*params, limit + 1),
    ).fetchone()
    return int(row[0]), int(row[1]), int(row[2]), int(row[3])


def projection_fits(connection: sqlite3.Connection, selection: Mapping[str, object]) -> bool:
    """True only if primary rows, state marker, and context are conservatively bounded."""

    try:
        predicate = "where not (source = ? and expires_at is not null)"
        params: tuple[object, ...] = ("approval-gate",)
        optional = _OPTIONAL_TEXT
        if selection["selection"] == "get":
            predicate += " and decision_id = ?"
            params += (selection["decision_id"],)
        else:
            optional += _DOCUMENT
            if selection.get("harness") is not None:
                predicate += " and harness = ?"
                params += (selection["harness"],)
        count, width, widest, bad = _aggregate(
            connection,
            table="policy_decisions",
            fields=("decision_id", *_BASE_TEXT, *optional, *_OPTIONAL_INT),
            type_error="typeof(decision_id) != 'integer' or " + _type_error(_BASE_TEXT, optional, _OPTIONAL_INT),
            predicate=predicate,
            params=params,
            limit=_MAX_ROWS,
        )
        primary = _ESCAPE * width + _ROW_FIXED * count
        if bad or count > _MAX_ROWS or primary >= _BUDGET:
            return False

        marker = connection.execute(
            "select coalesce(length(cast(payload_json as blob)),0), typeof(payload_json)"
            " from sync_state where state_key = 'policy_integrity'"
        ).fetchone()
        if marker is not None:
            if marker[1] != "text":
                return False
            primary += _ESCAPE * int(marker[0]) * (count + 1)
            if primary >= _BUDGET:
                return False
        if not count:
            return True
        max_context = widest
        context_width = 0
        # Stop immediately for very large history or malformed source types.
        # The legacy context request is optional; this preflight cannot make
        # a previously valid primary listing fail against a large context.
        for table, fields in _CONTEXT_TABLES.items():
            candidate_count, candidate_width, candidate_max, invalid = _aggregate(
                connection,
                table=table,
                fields=fields,
                type_error=_type_error((), fields),
                predicate="",
                params=(),
                limit=_MAX_CONTEXT_ROWS,
            )
            context_width += candidate_width
            if invalid or candidate_count > _MAX_CONTEXT_ROWS or context_width >= _MAX_CONTEXT_READ_BYTES:
                return False
            max_context = max(max_context, candidate_max)
        return primary + count * _ESCAPE * 5 * (max_context + 64) < _BUDGET
    except (sqlite3.DatabaseError, TypeError, ValueError, OverflowError):
        # Admission is read-only; an unavailable/malformed aggregate cannot
        # claim the native lane. The unchanged legacy path handles its own
        # storage diagnostics and optional context behaviour.
        return False
