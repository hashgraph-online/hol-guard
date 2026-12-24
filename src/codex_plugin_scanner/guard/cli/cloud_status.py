"""``hol-guard cloud status``: what this machine reports and what Guard Cloud shows."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
from collections.abc import Callable, Mapping
from typing import Any

from ..config import GuardConfig
from ..native_guard_store import CLOUD_CLI_STATUS_FEATURE, GUARD_STORE_FEATURE, _unavailable
from ..native_runtime import native_runtime_status
from ..runtime.fleet_posture import fleet_posture_managed
from ..store import GuardStore

MACHINE_SELF_PATH = "/api/guard/v1/fleet/machines/self"
_SELF_TIMEOUT_SECONDS = 8


def _last_sync_at(store: GuardStore) -> str | None:
    return store.cloud_status_rows().last_sync_at


def _section(parent: Mapping[str, Any], key: str) -> dict[str, Any]:
    value = parent.get(key)
    return value if isinstance(value, dict) else {}


def _legacy_last_sent_status(last: object) -> dict[str, object] | None:
    """An older resident returns the unprojected snapshot."""
    if not isinstance(last, dict) or not last:
        return None
    summary = _section(last, "summary")
    client = _section(summary, "client")
    policy = _section(summary, "policy")
    return {
        "sent_at": last.get("sentAt"),
        "inventory_mode": last.get("mode"),
        "inventory_digest": last.get("inventoryDigest"),
        "inventory_items_tracked": last.get("inventoryItemsTracked"),
        "payload_bytes": last.get("payloadBytes"),
        "client_version": client.get("version"),
        "tools": _section(last, "tools"),
        "policy_status": policy.get("status"),
        "policy_bundle_version": policy.get("appliedBundleVersion"),
    }


def _machine_self_url(sync_url: str) -> str:
    parts = urllib.parse.urlsplit(sync_url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, MACHINE_SELF_PATH, "", ""))


def fetch_cloud_machine_view(store: GuardStore) -> dict[str, object]:
    """Ask Guard Cloud what it currently shows for this machine.

    Never raises. Offline, signed-out and older Guard Cloud deployments return a
    status the caller prints as a plain message.
    """

    from ..runtime import cloud_bundle_sync, runner

    try:
        auth_context = runner._resolve_guard_sync_auth_context(store)
        request_url = _machine_self_url(runner._validate_guard_sync_url(runner._auth_context_sync_url(auth_context)))
    except Exception as error:
        return {
            "status": "not_connected",
            "message": "Not signed in to Guard Cloud. Run `hol-guard connect` to pair this machine.",
            "detail": type(error).__name__,
        }
    try:
        machine = cloud_bundle_sync.cloud_json_request(
            auth_context,
            url=request_url,
            body=None,
            timeout_seconds=_SELF_TIMEOUT_SECONDS,
            retry_timeout_seconds=_SELF_TIMEOUT_SECONDS,
        )
    except urllib.error.HTTPError as error:
        if error.code in {404, 405, 501}:
            return {
                "status": "not_supported",
                "message": "Guard Cloud does not show fleet machine status for this workspace yet.",
            }
        return {"status": "unavailable", "message": f"Guard Cloud answered HTTP {error.code}."}
    except (OSError, RuntimeError, ValueError) as error:
        return {
            "status": "offline",
            "message": "Could not reach Guard Cloud. The local summary above is still accurate.",
            "detail": type(error).__name__,
        }
    if not isinstance(machine, dict):
        return {"status": "unavailable", "message": "Guard Cloud returned an unexpected response."}
    return {"status": "ok", "machine": machine}


def _native_cloud_cli_status_available() -> bool:
    status = native_runtime_status()
    return (
        status.available
        and status.compatible
        and status.capabilities is not None
        and {GUARD_STORE_FEATURE, CLOUD_CLI_STATUS_FEATURE} <= set(status.capabilities.features)
    )


def _native_local_status(store: GuardStore, *, managed: bool, now: str) -> dict[str, object]:
    result = store._native_store_call(
        "cloud_cli_status",
        {"managed": managed, "generated_at": now},
    )
    if (
        not isinstance(result, dict)
        or set(result) != {"generated_at", "last_sync_at", "fleet_posture"}
        or result["generated_at"] != now
        or (result["last_sync_at"] is not None and not isinstance(result["last_sync_at"], str))
    ):
        raise _unavailable("native_guard_store_cloud_cli_status_invalid")
    posture = result["fleet_posture"]
    if (
        not isinstance(posture, dict)
        or set(posture) != {"reporting", "managed", "opt_out_ignored", "full_inventory_requested", "last_sent"}
        or posture["reporting"] not in ("full", "minimal")
        or posture["managed"] is not managed
        or type(posture["opt_out_ignored"]) is not bool
        or type(posture["full_inventory_requested"]) is not bool
        or (managed and posture["reporting"] != "full")
        or (not managed and posture["opt_out_ignored"])
    ):
        raise _unavailable("native_guard_store_cloud_cli_status_invalid")
    last = posture["last_sent"]
    if last is not None and (
        not isinstance(last, dict)
        or set(last)
        != {
            "sent_at",
            "inventory_mode",
            "inventory_digest",
            "inventory_items_tracked",
            "payload_bytes",
            "client_version",
            "tools",
            "policy_status",
            "policy_bundle_version",
        }
        or not isinstance(last["tools"], dict)
    ):
        raise _unavailable("native_guard_store_cloud_cli_status_invalid")
    return result


def _legacy_local_status(store: GuardStore, *, managed: bool, now: str) -> dict[str, object]:
    state = store.fleet_posture_state(status_projection=True)
    opted_out = state["opted_out"]
    last = state["last_sent_status"] if "last_sent_status" in state else _legacy_last_sent_status(state["last_sent"])
    return {
        "generated_at": now,
        "last_sync_at": _last_sync_at(store),
        "fleet_posture": {
            "reporting": "minimal" if opted_out and not managed else "full",
            "managed": managed,
            "opt_out_ignored": bool(opted_out and managed),
            "full_inventory_requested": state["full_inventory_requested"],
            "last_sent": last,
        },
    }


def build_cloud_status_payload(
    store: GuardStore,
    *,
    guard_config: GuardConfig | None,
    now: str,
    fetch_cloud: bool = True,
    cloud_fetcher: Callable[[GuardStore], dict[str, object]] | None = None,
) -> dict[str, object]:
    managed = fleet_posture_managed(guard_config)
    # Select compatibility before dispatch. A selected native method that
    # refuses or returns malformed data does not authorize a second read.
    if _native_cloud_cli_status_available():
        payload = _native_local_status(store, managed=managed, now=now)
    else:
        payload = _legacy_local_status(store, managed=managed, now=now)
    # Keep historic Python str() display coercion for non-string tool states.
    posture = _section(payload, "fleet_posture")
    last = posture.get("last_sent")
    if last is not None:
        tools = _section(last, "tools")
        posture["last_sent"] = {**last, "tools": dict(sorted((str(key), str(value)) for key, value in tools.items()))}
    if fetch_cloud:
        payload["cloud_sees"] = (cloud_fetcher or fetch_cloud_machine_view)(store)
    return payload


def _machine_lines(machine: Mapping[str, object]) -> list[str]:
    lines: list[str] = []
    for label, key in (
        ("Guard version", "guardVersion"),
        ("OS", "os"),
        ("Last seen", "lastSeenAt"),
        ("Policy", "policyStatus"),
        ("Inventory digest", "inventoryDigest"),
    ):
        value = machine.get(key)
        if value not in (None, ""):
            lines.append(f"  {label}: {value}")
    tools = machine.get("aiTools")
    if isinstance(tools, list):
        for tool in tools:
            if isinstance(tool, Mapping):
                lines.append(f"  {tool.get('harness')}: {tool.get('protectionState')}")
    if not lines:
        lines.append("  " + json.dumps(machine, sort_keys=True)[:400])
    return lines


def render_cloud_status_text(payload: Mapping[str, object]) -> str:
    posture = payload.get("fleet_posture")
    posture = posture if isinstance(posture, Mapping) else {}
    last_sent = posture.get("last_sent")
    lines = [f"Last sync: {payload.get('last_sync_at') or 'never'}"]
    detail = posture.get("reporting")
    suffix = " (managed install, cannot be turned off)" if posture.get("managed") else ""
    lines.append(f"Fleet posture reporting: {detail}{suffix}")
    if posture.get("full_inventory_requested"):
        lines.append("Full inventory: queued for the next sync")
    if isinstance(last_sent, Mapping):
        lines.append(
            f"Last sent: {last_sent.get('sent_at')} ({last_sent.get('inventory_mode')} inventory, "
            f"{last_sent.get('payload_bytes')} bytes)"
        )
        tools = last_sent.get("tools")
        if isinstance(tools, Mapping):
            for harness, state in tools.items():
                lines.append(f"  {harness}: {state}")
        lines.append(
            f"  policy: {last_sent.get('policy_status')} (bundle {last_sent.get('policy_bundle_version') or 'none'})"
        )
    else:
        lines.append("Last sent: nothing yet. Run `hol-guard sync` after connecting.")
    sees = payload.get("cloud_sees")
    if isinstance(sees, Mapping):
        lines.append("Cloud sees:")
        machine = sees.get("machine")
        if sees.get("status") == "ok" and isinstance(machine, Mapping):
            lines.extend(_machine_lines(machine))
        else:
            lines.append(f"  {sees.get('message')}")
    return "\n".join(lines)
