"""Build the ``fleet-posture/v1`` object that rides in ``syncContext.fleetPosture``.

The contract lives in ``contracts/fleet-posture/v1`` and is documented in
``docs/guard/fleet-posture.md``. This module collects the machine, AI-tool,
inventory and policy facts. The native runtime derives each tool's protection
state, decides whether the inventory goes out as ``full``, ``delta`` or
``digest_only``, and fits the payload under its byte cap
(``fleet_posture_inventory.rs``).

Building never writes inventory state. ``build_fleet_posture_state`` returns the
payload together with the next "last sent" snapshot, and the caller commits that
snapshot with ``commit_fleet_posture_sent`` only after Guard Cloud accepted the
request.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any

from ..native_runner_authority import native_runner_authority
from .fleet_posture_common import (
    CAPABILITY,
    FOLLOWUP_STATE_KEY,
    HARNESS_IDS,
    HASH_KEY_STATE_KEY,
    LAST_SENT_STATE_KEY,
    MAX_PAYLOAD_BYTES,
    SCHEMA_VERSION,
    iso,
    load_hash_key,
    utc,
)
from .fleet_posture_inventory import chunked_last, committed_state, projected_rows, store_home
from .fleet_posture_runtimes import RUNTIMES_TTL_SECONDS, runtimes_section
from .fleet_posture_tools import (
    AUTO_UPDATE_STATE_KEY,
    DIAGNOSTICS_TTL_SECONDS,
    DiagnosticsCache,
    client_facts,
    machine_section,
    tool_row,
)

if TYPE_CHECKING:
    from ..config import GuardConfig
    from ..harness_context import HarnessContext
    from ..store import GuardStore


@dataclass(frozen=True)
class FleetPostureSettings:
    """Inputs the builder needs besides the store and the harness list."""

    context: HarnessContext
    guard_config: GuardConfig | None = None
    now: datetime | None = None
    runtime: str = "python"
    # ``None`` reads the persisted opt-out from the store.
    reporting_enabled: bool | None = None
    force_full: bool | None = None
    extra: Mapping[str, object] = field(default_factory=dict)
    diagnostics_ttl_seconds: int = DIAGNOSTICS_TTL_SECONDS
    runtimes_ttl_seconds: int = RUNTIMES_TTL_SECONDS


@dataclass(frozen=True)
class FleetPostureBuild:
    """A built payload plus the snapshot to record once Guard Cloud accepts it."""

    payload: dict[str, object]
    next_state: dict[str, object]
    mode: str
    payload_bytes: int
    advanced_inventory: bool


# --------------------------------------------------------------------------- settings


def fleet_posture_managed(config: GuardConfig | None) -> bool:
    """MDM-managed installs always report; the opt-out is ignored for them."""

    return config is not None and getattr(config, "install_owner", "user") == "mdm"


def fleet_posture_opted_out(store: GuardStore) -> bool:
    """Whether the user ran ``hol-guard settings set fleet-posture off``."""

    return bool(store.fleet_posture_state()["opted_out"])


def set_fleet_posture_reporting(store: GuardStore, *, enabled: bool, now: str) -> dict[str, object]:
    """Persist the opt-out choice and return the new settings record."""

    return store.set_fleet_posture_reporting(enabled=enabled, now=now)


def fleet_posture_reporting_enabled(store: GuardStore, config: GuardConfig | None) -> bool:
    """Effective detail level: managed installs ignore the opt-out."""

    return fleet_posture_managed(config) or not fleet_posture_opted_out(store)


def request_full_inventory(store: GuardStore, *, source: str, now: str) -> None:
    """Make the next posture go out with ``inventory.mode = "full"``."""

    store.request_full_fleet_inventory(source=source, now=now)


def full_inventory_requested(store: GuardStore) -> bool:
    return bool(store.fleet_posture_state()["full_inventory_requested"])


# --------------------------------------------------------------------------- policy


def policy_section(store: GuardStore, acknowledgement: Mapping[str, object] | None) -> dict[str, object]:
    """Mirror the acknowledgement Guard is sending in the same request.

    Without one, the section reports the last policy bundle error the store
    recorded. The native runtime shapes the section.
    """

    return native_runner_authority(
        "fleet_policy_section",
        {
            "acknowledgement": dict(acknowledgement) if isinstance(acknowledgement, Mapping) else None,
            "last_error": store.get_sync_payload("policy_bundle_last_error"),
        },
        store_home(store),
    )


# --------------------------------------------------------------------------- build


def _native_inventory_owner(store: GuardStore) -> bool:
    from ..native_runtime import native_runtime_status
    from ..store import GuardStore
    from ..store_connection_scope import owns_scope

    if type(store) is not GuardStore or owns_scope(store):
        return False
    if (
        store._guard_source != "default"
        or store._daemon_managed_schema
        or not store.guard_home.is_absolute()
        or store.path != store.guard_home / "guard.db"
        or store.path.is_symlink()
        or not store.path.is_file()
    ):
        return False
    status = native_runtime_status()
    return bool(
        status.available
        and status.compatible
        and status.identity is not None
        and status.capabilities is not None
        and "native-fleet-posture-stateless-v3" in status.capabilities.features
    )


def _hex(value: object, size: int) -> bool:
    return isinstance(value, str) and len(value) == size and all(ch in "0123456789abcdef" for ch in value)


def _digest(value: object) -> bool:
    return isinstance(value, str) and value.startswith("sha256:") and _hex(value[7:], 64)


def _bounded_count(value: object, maximum: int = 50_000) -> bool:
    return type(value) is int and 0 <= value <= maximum


def _valid_prepared_plan(plan: object, detail: bool) -> bool:
    if not isinstance(plan, dict) or set(plan) != {
        "current_count",
        "changed_count",
        "gone_count",
        "detail",
        "refreshing",
        "resuming",
        "reset",
        "changed",
        "gone",
    }:
        return False
    if not all(_bounded_count(plan[k]) for k in ("current_count", "changed_count", "gone_count")):
        return False
    if plan["changed_count"] > plan["current_count"] or plan["detail"] is not detail:
        return False
    if not all(type(plan[k]) is bool for k in ("refreshing", "resuming")):
        return False
    reset, changed, gone = plan["reset"], plan["changed"], plan["gone"]
    if not isinstance(reset, list) or len(reset) > 13:
        return False
    if any(not isinstance(chunk, list) or not 0 < len(chunk) <= 4096 for chunk in reset) or any(
        len(chunk) != 4096 for chunk in reset[:-1]
    ):
        return False
    indices = [index for chunk in reset for index in chunk]
    if not all(_bounded_count(index, 49_999) for index in indices) or indices != sorted(set(indices)):
        return False
    if not isinstance(changed, list) or len(changed) != min(plan["changed_count"], 250):
        return False
    if not isinstance(gone, list) or len(gone) != min(plan["gone_count"], 250):
        return False
    if (not detail and (reset or changed or gone)) or (plan["resuming"] and not plan["refreshing"]):
        return False
    keys: list[str] = []
    for entry in changed:
        if not isinstance(entry, dict) or set(entry) != {"key", "item"} or not _hex(entry["key"], 32):
            return False
        item = entry["item"]
        if not isinstance(item, dict) or set(item) != {
            "kind",
            "name",
            "version",
            "hash",
            "harness",
            "source",
            "pathHash",
            "firstSeenAt",
            "lastSeenAt",
        }:
            return False
        if item["kind"] not in ("skill", "mcp_server", "plugin", "package", "hook") or item["harness"] not in tuple(
            HARNESS_IDS
        ):
            return False
        if item["source"] not in ("marketplace", "project", "user", "lockfile", "config", "unknown"):
            return False
        if not isinstance(item["name"], str) or not 0 < len(item["name"]) <= 200:
            return False
        if item["version"] is not None or any(
            item[key] is not None and not _digest(item[key]) for key in ("hash", "pathHash")
        ):
            return False
        if not all(isinstance(item[key], str) for key in ("firstSeenAt", "lastSeenAt")):
            return False
        keys.append(entry["key"])
    if keys != sorted(set(keys)):
        return False
    gone_indices: list[int] = []
    for entry in gone:
        if not isinstance(entry, dict) or set(entry) != {"prior_index", "report_removal"}:
            return False
        if not _bounded_count(entry["prior_index"], 49_999) or type(entry["report_removal"]) is not bool:
            return False
        gone_indices.append(entry["prior_index"])
    return gone_indices == sorted(set(gone_indices)) and not set(indices).intersection(gone_indices)


def _validate_preparation(prepared: object, *, binding: str, detail: bool) -> bool:
    if (
        not isinstance(prepared, dict)
        or set(prepared)
        != {
            "schema",
            "binding",
            "old_rows_ascii",
            "old_rows_utf8",
            "data",
        }
        or prepared["schema"] != "fleet-inventory-prepared.v3"
        or prepared["binding"] != binding
    ):
        return False
    if not all(_bounded_count(prepared[k], 4 * 1024 * 1024) for k in ("old_rows_ascii", "old_rows_utf8")):
        return False
    if not 4 <= prepared["old_rows_utf8"] <= prepared["old_rows_ascii"]:
        return False
    try:
        if (
            len(json.dumps(prepared, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False))
            > 1024 * 1024
        ):
            return False
    except (TypeError, ValueError, RecursionError):
        return False
    data = prepared["data"]
    if not isinstance(data, dict) or set(data) != {"plan", "facts"} or not _valid_prepared_plan(data["plan"], detail):
        return False
    facts = data["facts"]
    if not isinstance(facts, dict) or set(facts) != {"count", "digest", "harnesses"}:
        return False
    if (
        not _bounded_count(facts["count"])
        or facts["count"] != data["plan"]["current_count"]
        or not _digest(facts["digest"])
    ):
        return False
    harnesses = facts["harnesses"]
    if not isinstance(harnesses, dict) or not set(harnesses).issubset(HARNESS_IDS):
        return False
    count = 0
    for fact in harnesses.values():
        if not isinstance(fact, dict) or set(fact) != {"count", "digest"}:
            return False
        if not _bounded_count(fact["count"]) or not fact["count"] or not _digest(fact["digest"]):
            return False
        count += fact["count"]
    return count == facts["count"]


def _prepare_wire_shape(value: object, depth: int = 2) -> bool:
    # Known args sit at depth 2 in the resident frame. The previous runner
    # did not validate these fields until after diagnostics. Conservatively
    # leave odd/deep/oversize/number representations to that old route.
    if depth > 32:
        return False
    if value is None or type(value) is bool or isinstance(value, str):
        return True
    if type(value) is int:
        return -(2**63) <= value <= 2**64 - 1
    if isinstance(value, list):
        return len(value) <= 4096 and all(_prepare_wire_shape(item, depth + 1) for item in value)
    if isinstance(value, dict):
        return len(value) <= 4096 and all(
            isinstance(key, str) and _prepare_wire_shape(item, depth + 1) for key, item in value.items()
        )
    return False


def _prepare_inventory(
    store: GuardStore,
    *,
    hash_key: bytes,
    last: dict[str, Any] | None,
    now: datetime,
    force_full: bool,
    detail: bool,
) -> dict[str, Any] | None:
    if not _native_inventory_owner(store):
        return None
    # This purely constructs the already-known fields. Nonencodable/large
    # prior data stays on the old route BEFORE dispatch; old build then owns
    # its exact error at the original post-probe point.
    try:
        known = {
            "hash_key": hash_key.decode("utf-8"),
            "last": chunked_last(last),
            "now": now.isoformat(),
            "force_full": bool(force_full),
            "detail": bool(detail),
            "max_payload_bytes": MAX_PAYLOAD_BYTES,
        }
        material = json.dumps(
            {"domain": "fleet-inventory-stateless-v3", "home": str(store.guard_home), "known": known},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
        utf8 = json.dumps(known, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (UnicodeError, TypeError, ValueError, RecursionError):
        return None
    if max(len(material), len(utf8)) > 1024 * 1024 or not _prepare_wire_shape(known):
        return None
    reply = store._native_store_call("fleet_inventory_prepare_v3", known)
    if reply == {"status": "legacy_required"}:
        return None
    if not isinstance(reply, dict) or set(reply) != {"status", "prepared"} or reply["status"] != "prepared":
        raise RuntimeError("native fleet inventory preparation returned no complete answer")
    prepared = reply["prepared"]
    if not _validate_preparation(prepared, binding=hashlib.sha256(material).hexdigest(), detail=bool(detail)):
        raise RuntimeError("native fleet inventory preparation returned an invalid plan")
    return prepared


def build_fleet_posture_state(
    store: GuardStore,
    harnesses: Iterable[str],
    settings: FleetPostureSettings,
    *,
    acknowledgement: Mapping[str, object] | None = None,
) -> FleetPostureBuild:
    """Collect the posture and plan the inventory transmission."""

    now = utc(settings.now)
    config = settings.guard_config
    detail = (
        settings.reporting_enabled
        if settings.reporting_enabled is not None
        else fleet_posture_reporting_enabled(store, config)
    )
    if settings.reporting_enabled is not None:
        detail = bool(settings.reporting_enabled) or fleet_posture_managed(config)
    state = store.fleet_posture_state()
    force_full = settings.force_full if settings.force_full is not None else state["full_inventory_requested"]
    last = state["last_sent"]

    now_text = iso(now)
    # Raises when the inventory cannot be read: the runner then omits this posture
    # rather than reporting an empty inventory.
    hash_key = load_hash_key(store, now_text)
    from .fleet_posture_aibom import fleet_inventory_rows

    prepared = _prepare_inventory(store, hash_key=hash_key, last=last, now=now, force_full=force_full, detail=detail)
    rows = None if prepared is not None else projected_rows(fleet_inventory_rows(store))
    diagnostics_cache = DiagnosticsCache(store, now=now, ttl_seconds=settings.diagnostics_ttl_seconds)
    tools: list[dict[str, object]] = []
    for harness in harnesses:
        if harness not in HARNESS_IDS:
            continue
        diagnostics = diagnostics_cache.lookup(harness, settings.context)
        if diagnostics is None:
            continue
        tools.append(tool_row(harness=harness, diagnostics=diagnostics, store=store, config=config))
    if prepared is None:
        diagnostics_cache.save()
    pending_saves: list[Callable[[], None]] = []
    ttl = settings.runtimes_ttl_seconds
    defer = pending_saves.append if prepared is not None else None
    runtimes = (
        runtimes_section(store, settings.context, hash_key=hash_key, now=now, ttl_seconds=ttl, defer_save=defer)
        if detail
        else None
    )
    request = {
        "hash_key": hash_key.decode("utf-8"),
        "last": chunked_last(last),
        "now": now.isoformat(),
        "force_full": bool(force_full),
        "detail": bool(detail),
        "max_payload_bytes": MAX_PAYLOAD_BYTES,
        "client": client_facts(store, settings.runtime),
        "machine": machine_section(include_os_version=detail, hash_key=hash_key),
        "policy": policy_section(store, acknowledgement),
        "runtimes": runtimes,
        "tools": tools,
    }
    if prepared is None:
        built = native_runner_authority("fleet_posture_build", {**request, "rows": rows}, store_home(store))
    else:
        # Pure finish: no new SQLite read, no TTL/lease, no retry on refusal.
        built = native_runner_authority(
            "fleet_inventory_finish_v3", {**request, "prepared": prepared}, store_home(store)
        )
        if (
            not isinstance(built, dict)
            or set(built) != {"payload", "next_state", "mode", "payload_bytes", "advanced_inventory"}
            or not isinstance(built["payload"], dict)
            or not isinstance(built["next_state"], dict)
            or not isinstance(built["mode"], str)
            or type(built["payload_bytes"]) is not int
            or type(built["advanced_inventory"]) is not bool
        ):
            raise RuntimeError("native fleet inventory finish returned no complete answer")
    report = FleetPostureBuild(
        payload=built["payload"],
        next_state=committed_state(last, built["next_state"]),
        mode=built["mode"],
        payload_bytes=built["payload_bytes"],
        advanced_inventory=built["advanced_inventory"],
    )
    if prepared is not None:
        diagnostics_cache.save()
        for save in pending_saves:
            save()
    return report


def commit_fleet_posture_sent(store: GuardStore, built: FleetPostureBuild, *, now: str) -> None:
    """Record what Guard Cloud accepted so the next build can send a delta."""

    store.commit_fleet_posture_sent(next_state=built.next_state, advanced_inventory=built.advanced_inventory, now=now)


def last_sent_fleet_posture(store: GuardStore) -> dict[str, object] | None:
    last = store.fleet_posture_state()["last_sent"]
    return last or None


__all__ = [
    "AUTO_UPDATE_STATE_KEY",
    "CAPABILITY",
    "FOLLOWUP_STATE_KEY",
    "HASH_KEY_STATE_KEY",
    "LAST_SENT_STATE_KEY",
    "MAX_PAYLOAD_BYTES",
    "SCHEMA_VERSION",
    "FleetPostureBuild",
    "FleetPostureSettings",
    "build_fleet_posture_state",
    "commit_fleet_posture_sent",
    "fleet_posture_managed",
    "fleet_posture_opted_out",
    "fleet_posture_reporting_enabled",
    "full_inventory_requested",
    "last_sent_fleet_posture",
    "policy_section",
    "request_full_inventory",
    "set_fleet_posture_reporting",
]
