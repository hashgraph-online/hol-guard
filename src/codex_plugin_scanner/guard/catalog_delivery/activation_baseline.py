"""Authenticated legacy baseline retained while the first pack commit is pending."""

from __future__ import annotations

import sqlite3

from ..native_policy_snapshot_constants import NativePolicySnapshotError
from . import lifecycle
from .pack_store import decode

SCHEMA = "guard.command-pack-legacy-baseline.v1"
PURPOSE = "command-pack-legacy-baseline.v1"


def is_baseline(data):
    if not isinstance(data, str) or not 0 < len(data.encode("utf-8")) <= 64 * 1024:
        raise ValueError("activation record exceeds byte budget")
    value = decode(data.encode())
    return isinstance(value, dict) and value.get("schema") == SCHEMA


def verify(row, key):
    """The authenticated baseline; the runtime checks it binds revision 0."""
    return lifecycle.record(
        "verify",
        "baseline",
        key=key,
        record=row["record_json"],
        digest=row["record_digest"],
        mac=row["record_mac"],
        revision=row["revision"],
    )["value"]


def baseline_request(store, metadata, *, recorded_at):
    """The legacy baseline the resident retains with a first activation.

    A store whose schema already activated packs keeps the baseline or
    activation it holds, and the resident authenticates that row when it
    reserves the draft. Otherwise the resident upgrades the schema and seals
    the baseline into the empty slot in the transaction that reserves the
    draft. A slot still empty after an upgraded schema means an earlier
    first activation was refused, so the baseline is sent again.
    """
    method = "command_pack_baseline_retained"
    answer = store._native_store_call(method, {})
    if not isinstance(answer, dict):
        raise NativePolicySnapshotError(f"native {method} returned no answer")
    if set(answer) == {"state", "table"} and answer["state"] == "schema_missing":
        table = answer["table"]
        if table in ("extension_control_schema_migration", "extension_command_pack_activation"):
            raise sqlite3.OperationalError(f"no such table: {table}")
    if set(answer) != {"present"} or type(answer["present"]) is not bool:
        raise NativePolicySnapshotError(f"native {method} returned no answer")
    if answer["present"]:
        return None
    return {
        **{name: getattr(metadata, name) for name in ("program_digest", "catalog_digest", "trust_digest")},
        "recorded_at": recorded_at,
    }
