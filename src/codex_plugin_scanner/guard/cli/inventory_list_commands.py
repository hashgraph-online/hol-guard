"""``hol-guard extensions list`` and ``hol-guard mcp list``: read local state.

``extensions list`` reads the inventory table fleet posture reports from, so what it
prints is what Guard can send to Guard Cloud. ``mcp list`` reads the connector store
the Protect page reads, so the two always agree. Before it reads, ``mcp list`` records
which harness configs declare each server (and a remote server's endpoint), as
``hol-guard apps`` does; a server first seen through its tool calls would otherwise
show no endpoint. No grant changes and nothing is sent.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
from typing import TYPE_CHECKING, TextIO, cast

from ..runtime.connector_setup_items import connector_setup_href, connector_setup_input, connector_setup_summary
from ..runtime.fleet_posture_aibom import fleet_inventory_rows
from ..runtime.fleet_posture_inventory import projected_rows, reportable_inventory_rows, store_home

if TYPE_CHECKING:
    from ..harness_context import HarnessContext
    from ..store import GuardStore

_EXTENSION_READ_BUDGET_SECONDS = 8.0

# Guard command name -> (parser attribute naming the subcommand, inventory kind, kinds listed).
_LIST_COMMANDS: dict[str, tuple[str, str, frozenset[str]]] = {
    "extensions": ("extension_builder_command", "extensions", frozenset({"plugin"})),
    "mcp": ("mcp_command", "mcp", frozenset({"mcp_server"})),
}


def configure_inventory_list_parser(parser: argparse.ArgumentParser) -> None:
    """Arguments shared by ``extensions list`` and ``mcp list``."""

    from .commands_parser_helpers import _add_guard_common_args

    _add_guard_common_args(parser)
    parser.add_argument("--json", action="store_true")


def is_inventory_list_command(args: argparse.Namespace) -> bool:
    spec = _LIST_COMMANDS.get(str(getattr(args, "guard_command", "")))
    return spec is not None and getattr(args, spec[0], None) == "list"


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def inventory_list_payload(
    store: GuardStore,
    *,
    command: str,
    generated_at: str,
) -> dict[str, object]:
    """Reported inventory items for ``command`` (``extensions`` or ``mcp``), sorted by harness and name.

    Selection is ``reportable_inventory_rows``, the same function fleet posture sends from.
    """

    from ..native_context import _native_runtime_status_memo
    from ..native_runner_authority import NativeRunnerAuthorityRefusalError, native_runner_authority

    source = fleet_inventory_rows(store)
    status = _native_runtime_status_memo()
    if command != "extensions" or (
        status.available
        and status.compatible
        and status.capabilities is not None
        and "runner-authority-v1" in status.capabilities.features
        and "fleet-extension-rows-v1" not in status.capabilities.features
    ):
        return _legacy_inventory_list(source, store_home(store), command, generated_at)
    guard_home = store_home(store)
    request = {"rows": projected_rows(source)}
    # A compatible active resident may be older than the installed runtime
    # probed above. Give both attempts one normal authority + cold-start window.
    deadline = monotonic() + _EXTENSION_READ_BUDGET_SECONDS
    try:
        reply = native_runner_authority("fleet_extension_rows", request, guard_home, deadline_monotonic=deadline)
    except NativeRunnerAuthorityRefusalError as error:
        if str(error) != "native_runner_authority_unknown_kind" or monotonic() >= deadline:
            raise
        return _legacy_inventory_list(source, guard_home, command, generated_at, deadline_monotonic=deadline)
    return _bind_extensions_list(reply, source, generated_at)


def _bind_extensions_list(
    reply: dict[str, object], source: list[dict[str, object]], generated_at: str
) -> dict[str, object]:
    """Bind the native list to the opaque local metadata at each returned source index."""
    from ..native_runner_authority import NativeRunnerAuthorityError

    raw_rows, count = reply.get("items"), reply.get("count")
    error = "native_extensions_inventory_list_invalid"
    if reply.get("kind") != "extensions" or not isinstance(raw_rows, list) or type(count) is not int:
        raise NativeRunnerAuthorityError(error)
    rows = cast("list[object]", raw_rows)
    if count != len(rows):
        raise NativeRunnerAuthorityError(error)
    items: list[dict[str, object]] = []
    seen: set[int] = set()
    for entry in rows:
        if not isinstance(entry, list):
            raise NativeRunnerAuthorityError(error)
        cells = cast("list[object]", entry)
        if len(cells) != 7:
            raise NativeRunnerAuthorityError(error)
        index, name, harness, artifact_type, path, first, last = cells
        if (
            type(index) is not int
            or not 0 <= index < len(source)
            or index in seen
            or any(not isinstance(value, str) for value in (name, harness, artifact_type, first, last))
            or (path is not None and not isinstance(path, str))
        ):
            raise NativeRunnerAuthorityError(error)
        seen.add(index)
        row = source[index]
        items.append(
            {
                "name": name,
                "harness": harness,
                "artifact_type": artifact_type,
                "source_scope": _text(row.get("source_scope")),
                "config_path": path,
                "artifact_hash": _text(row.get("artifact_hash")),
                "policy_action": _text(row.get("last_policy_action")),
                "first_seen_at": first,
                "last_seen_at": last,
            }
        )
    return {"generated_at": generated_at, "kind": "extensions", "count": count, "items": items}


def _legacy_inventory_list(
    source: list[dict[str, object]],
    guard_home: Path | None,
    command: str,
    generated_at: str,
    *,
    deadline_monotonic: float | None = None,
) -> dict[str, object]:
    """Apply the old CLI projection only when the compatible runtime lacks the feature."""
    _, kind, reported_kinds = _LIST_COMMANDS[command]
    items: list[dict[str, object]] = []
    for selected in reportable_inventory_rows(source, guard_home=guard_home, deadline_monotonic=deadline_monotonic):
        if selected.kind not in reported_kinds:
            continue
        row = selected.row
        items.append(
            {
                "name": selected.name,
                "harness": selected.harness,
                "artifact_type": str(row.get("artifact_type") or ""),
                "source_scope": _text(row.get("source_scope")),
                "config_path": selected.config_path,
                "artifact_hash": _text(row.get("artifact_hash")),
                "policy_action": _text(row.get("last_policy_action")),
                "first_seen_at": selected.first_seen_at,
                "last_seen_at": selected.last_seen_at,
            }
        )
    items.sort(key=lambda item: (str(item["harness"]), str(item["name"]), str(item["config_path"] or "")))
    return {"generated_at": generated_at, "kind": kind, "count": len(items), "items": items}


_STATE_ORDER = {"needs_setup": 0, "allowed": 1, "blocked": 2}


def mcp_list_payload(store: GuardStore, *, generated_at: str, dashboard_url: str | None) -> dict[str, object]:
    """MCP servers as the Protect page lists them, grouped by what they need."""

    from ..native_runner_authority import (
        NativeRunnerAuthorityError,
        NativeRunnerAuthorityRefusalError,
        native_runner_authority,
    )

    inputs = connector_setup_input(store)
    try:
        reply: dict[str, object] = native_runner_authority(
            "connector_mcp_report",
            {"items": inputs, "dashboard_url": dashboard_url, "generated_at": generated_at},
            guard_home=store.guard_home,
        )
    except NativeRunnerAuthorityRefusalError as error:
        # The extra report metadata can exceed the encoder limit even when
        # the same captured items fit the older Rust setup-rows request.
        if str(error) not in {
            "native_runner_authority_unknown_kind",
            "native_runner_authority_request_too_large",
            "native_runner_authority_response_too_large",
        }:
            raise
        return _legacy_mcp_list(store, inputs=inputs, generated_at=generated_at, dashboard_url=dashboard_url)

    keys = ("generated_at", "kind", "count", "counts", "protect_url", "items")
    rows, counts, count = reply.get("items"), reply.get("counts"), reply.get("count")
    protect_url = reply.get("protect_url")
    if (
        reply.keys() != set(keys)
        or reply.get("generated_at") != generated_at
        or reply.get("kind") != "mcp"
        or not isinstance(rows, list)
        or type(count) is not int
        or count != len(cast("list[object]", rows))
        or not isinstance(counts, dict)
        or counts.keys() != _STATE_ORDER.keys()
        or (protect_url is not None and not isinstance(protect_url, str))
    ):
        raise NativeRunnerAuthorityError("native_mcp_inventory_list_invalid")
    totals = list(cast("dict[str, object]", counts).values())
    if any(type(total) is not int or total < 0 for total in totals) or sum(cast("list[int]", totals)) != count:
        raise NativeRunnerAuthorityError("native_mcp_inventory_list_invalid")
    # Keep the CLI's original JSON key order independent of the native map.
    items = [_checked_mcp_row(row) for row in cast("list[object]", rows)]
    typed_counts = cast("dict[str, object]", counts)
    return {
        **{name: reply[name] for name in keys},
        "counts": {status: typed_counts[status] for status in _STATE_ORDER},
        "items": items,
    }


def _checked_mcp_row(row: object) -> dict[str, object]:
    from ..native_runner_authority import NativeRunnerAuthorityError

    keys = ("cli_id", "name", "status", "source_label", "remote_origin", "declared_sources", "setup_url")
    if not isinstance(row, dict):
        raise NativeRunnerAuthorityError("native_mcp_inventory_list_invalid")
    row = cast("dict[str, object]", row)
    if not (
        row.keys() == set(keys)
        and isinstance(row["cli_id"], str)
        and isinstance(row["name"], str)
        and isinstance(status := row["status"], str)
        and status in _STATE_ORDER
        and all(row[key] is None or isinstance(row[key], str) for key in ("source_label", "remote_origin", "setup_url"))
        and isinstance(sources := row["declared_sources"], list)
        and all(isinstance(source, str) for source in cast("list[object]", sources))
    ):
        raise NativeRunnerAuthorityError("native_mcp_inventory_list_invalid")
    return {key: row[key] for key in keys}


def _legacy_mcp_list(
    store: GuardStore, *, inputs: list[dict[str, object]], generated_at: str, dashboard_url: str | None
) -> dict[str, object]:
    items: list[dict[str, object]] = []
    for item in connector_setup_summary(store, inputs=inputs).items:
        if item.surface != "mcp":
            continue
        status = "needs_setup" if item.needs_setup else item.state
        if status not in _STATE_ORDER:
            continue
        items.append(
            {
                "cli_id": item.cli_id,
                "name": item.name,
                "status": status,
                "source_label": item.source_label,
                "remote_origin": item.remote_origin,
                "declared_sources": list(item.declared_sources),
                "setup_url": connector_setup_href(dashboard_url, item.cli_id),
            }
        )
    items.sort(key=lambda entry: (_STATE_ORDER[str(entry["status"])], str(entry["name"]).lower(), str(entry["cli_id"])))
    counts = {status: sum(1 for entry in items if entry["status"] == status) for status in _STATE_ORDER}
    return {
        "generated_at": generated_at,
        "kind": "mcp",
        "count": len(items),
        "counts": counts,
        "protect_url": connector_setup_href(dashboard_url),
        "items": items,
    }


def run_inventory_list_command(
    args: argparse.Namespace,
    *,
    store: GuardStore,
    context: HarnessContext | None = None,
    output_stream: TextIO | None = None,
) -> int:
    from .render import emit_guard_payload

    command = str(args.guard_command)
    generated_at = datetime.now(timezone.utc).isoformat()
    if command == "mcp":
        from ..native_daemon_peer import load_guard_daemon_endpoint_url

        if context is not None:
            from ..mcp_discovery_client import observe_configured_mcp_servers

            # Listing changes no grant: record remote declarations only.
            observe_configured_mcp_servers(store, context=context, seen_at=generated_at, stdio=False)

        payload = mcp_list_payload(
            store,
            generated_at=generated_at,
            dashboard_url=load_guard_daemon_endpoint_url(store.guard_home),
        )
    else:
        payload = inventory_list_payload(store, command=command, generated_at=generated_at)
    emit_guard_payload(f"{command}.list", payload, bool(getattr(args, "json", False)), output_stream)
    return 0


__all__ = [
    "configure_inventory_list_parser",
    "inventory_list_payload",
    "is_inventory_list_command",
    "mcp_list_payload",
    "run_inventory_list_command",
]
