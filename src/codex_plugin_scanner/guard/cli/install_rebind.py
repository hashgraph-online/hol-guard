"""Answer Desktop's post-update ``install`` without the lifecycle gate when it changes nothing new.

After a Core update, Desktop runs ``hol-guard install <harness>... --json`` with no
approval factors to point each protected harness at the new Core. The lifecycle
gate then refuses it, so every update ended in a "repair needed" banner and
Desktop kept every old Core version on disk.

Rebinding the artifacts of an already active managed install is not a new
protection decision: the daemon runs the same reconcile pass on every tick
without an approval (``reconcile_runtime_artifacts``: harness launchers, hooks,
Cursor hook scripts and package shims). This module runs that pass first. When
every requested harness is an active managed install and the whole pass
finished without a failure or error, the command reports success without
asking for approval. Desktop prunes old Core versions after that success, so
any artifact the pass could not bring onto this Core keeps the gated path.
Anything else, such as a harness that was never installed or an explicit home
or workspace, also falls through to the gated install unchanged.
"""

from __future__ import annotations

import argparse
import sqlite3
from collections.abc import Mapping
from typing import TextIO

from ..harness_context import HarnessContext
from ..runtime_artifact_reconciliation import reconcile_runtime_artifacts
from ..store import GuardStore
from .install_targets import _resolve_targets
from .managed_install_payload import managed_install_payload
from .render import emit_guard_payload

_EXPLICIT_LOCATION_ARGS = ("home", "guard_home", "workspace")
# A store or runtime that cannot answer (for example a missing native runtime)
# leaves the install to the gated path, which knows how to restore the runtime.
# A schema-lock ``TimeoutError`` is an ``OSError`` and takes the same route.
_UNAVAILABLE = (OSError, RuntimeError, ValueError, TypeError, sqlite3.Error)


def _requested_harnesses(args: argparse.Namespace) -> list[str] | None:
    if getattr(args, "guard_command", None) != "install":
        return None
    if bool(getattr(args, "dry_run", False)) or bool(getattr(args, "all", False)):
        return None
    if any(getattr(args, name, None) for name in _EXPLICIT_LOCATION_ARGS):
        return None
    requested = getattr(args, "harness", None)
    if isinstance(requested, str):
        requested = [requested]
    if not isinstance(requested, (list, tuple)) or not requested:
        return None
    if not all(isinstance(item, str) and item.strip() for item in requested):
        return None
    return list(requested)


def _active_installs(store: GuardStore) -> dict[str, Mapping[str, object]]:
    return {
        str(install["harness"]): install
        for install in store.list_managed_installs()
        if isinstance(install.get("harness"), str) and install.get("active") is True
    }


def rebind_active_installs(
    args: argparse.Namespace,
    *,
    context: HarnessContext,
    output_stream: TextIO,
) -> int | None:
    """Return an exit code when the install was satisfied by the ungated rebind, else ``None``.

    This is glue over the Python reconcile pass, which has no native equivalent
    yet; it moves to Rust with ``reconcile_runtime_artifacts``.
    """

    requested = _requested_harnesses(args)
    if requested is None:
        return None
    try:
        store = GuardStore(context.guard_home, prime_policy_integrity=False)
        targets = _resolve_targets("install", requested, False, context, store)
        active = _active_installs(store)
        if not targets or any(target not in active for target in targets):
            return None
        result = reconcile_runtime_artifacts(store, home_dir=context.home_dir)
        if not result.healthy:
            return None
        refreshed = _active_installs(store)
        if any(target not in refreshed for target in targets):
            return None
        managed_installs = [managed_install_payload(dict(refreshed[target])) for target in targets]
    except _UNAVAILABLE:
        return None
    payload: dict[str, object] = {
        "command": "install",
        "status": "current",
        "managed_installs": managed_installs,
        "auto_detected": False,
        "rebound": [target for target in targets if target in result.repaired_harnesses],
        "refreshed_launchers": list(result.refreshed_launchers),
        "repaired_package_managers": list(result.repaired_package_managers),
    }
    if len(managed_installs) == 1:
        payload["managed_install"] = managed_installs[0]
    if bool(getattr(args, "json", False)):
        emit_guard_payload("install", payload, True, output_stream)
    else:
        print(f"Guard hooks are current for {', '.join(targets)}.", file=output_stream)
    return 0
