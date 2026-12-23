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

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING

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
    from collections.abc import Callable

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

    if type(store) is not GuardStore:
        return False
    # The native store contract only accepts the direct, initialized store in
    # this home. Keep other store modes on the existing inventory route.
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
        and "native-fleet-posture-store-projection-v1" in status.capabilities.features
    )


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

    native_inventory = _native_inventory_owner(store)
    rows = None if native_inventory else projected_rows(fleet_inventory_rows(store))
    diagnostics_cache = DiagnosticsCache(store, now=now, ttl_seconds=settings.diagnostics_ttl_seconds)
    tools: list[dict[str, object]] = []
    for harness in harnesses:
        if harness not in HARNESS_IDS:
            continue
        diagnostics = diagnostics_cache.lookup(harness, settings.context)
        if diagnostics is None:
            continue
        tools.append(tool_row(harness=harness, diagnostics=diagnostics, store=store, config=config))
    if not native_inventory:
        diagnostics_cache.save()

    # Runtime identities are detail: a minimal report leaves them out.
    runtime_cache_writes: list[Callable[[], None]] = []
    runtimes = (
        runtimes_section(
            store,
            settings.context,
            hash_key=hash_key,
            now=now,
            ttl_seconds=settings.runtimes_ttl_seconds,
            defer_cache_write=runtime_cache_writes.append if native_inventory else None,
        )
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
    if native_inventory:
        built = store._native_store_call("fleet_posture_build_from_store", request)
        if (
            not isinstance(built, dict)
            or set(built) != {"payload", "next_state", "mode", "payload_bytes", "advanced_inventory"}
            or not isinstance(built["payload"], dict)
            or not isinstance(built["next_state"], dict)
            or not isinstance(built["mode"], str)
            or type(built["payload_bytes"]) is not int
            or type(built["advanced_inventory"]) is not bool
        ):
            raise RuntimeError("native fleet inventory projection returned no complete answer")
        diagnostics_cache.save()
        for save in runtime_cache_writes:
            save()
    else:
        built = native_runner_authority("fleet_posture_build", {**request, "rows": rows}, store_home(store))
    return FleetPostureBuild(
        payload=built["payload"],
        next_state=committed_state(last, built["next_state"]),
        mode=built["mode"],
        payload_bytes=built["payload_bytes"],
        advanced_inventory=built["advanced_inventory"],
    )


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
