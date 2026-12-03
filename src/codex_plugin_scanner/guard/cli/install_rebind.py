"""Answer Desktop's post-update ``install`` without the lifecycle gate when it changes nothing new.

After a Core update, Desktop runs ``hol-guard install <harness>... --json`` with no
approval factors to point each protected harness at the new Core. The lifecycle
gate then refuses it, so every update ended in a "repair needed" banner and
Desktop kept every old Core version on disk.

Rebinding the hooks of an already active managed install is not a new
protection decision: the daemon runs the same repair on every tick without an
approval (``runtime_artifact_reconciliation``). This module runs that repair
first. When every requested harness is an active managed install and none of
them still fails after it, the command reports success without asking for
approval. Anything else, such as a harness that was never installed or an
explicit home or workspace, falls through to the gated install unchanged.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Mapping
from typing import TextIO

from ..harness_context import HarnessContext
from ..runtime_artifact_reconciliation import repair_failing_managed_harness_hooks
from ..store import GuardStore
from .install_targets import _resolve_targets

_EXPLICIT_LOCATION_ARGS = ("home", "guard_home", "workspace")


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
    """Return an exit code when the install was satisfied by the ungated rebind, else ``None``."""

    requested = _requested_harnesses(args)
    if requested is None:
        return None
    store = GuardStore(context.guard_home)
    try:
        targets = _resolve_targets("install", requested, False, context, store)
    except ValueError:
        return None
    active = _active_installs(store)
    if not targets or any(target not in active for target in targets):
        return None
    repaired, failed = repair_failing_managed_harness_hooks(store, home_dir=context.home_dir)
    if any(target in failed for target in targets):
        return None
    refreshed = _active_installs(store)
    if any(target not in refreshed for target in targets):
        return None
    payload = {
        "command": "install",
        "status": "current",
        "managed_installs": [refreshed[target] for target in targets],
        "rebound": [target for target in targets if target in repaired],
    }
    if bool(getattr(args, "json", False)):
        print(json.dumps(payload, indent=2, default=str), file=output_stream)
    else:
        print(f"Guard hooks are current for {', '.join(targets)}.", file=output_stream)
    return 0
