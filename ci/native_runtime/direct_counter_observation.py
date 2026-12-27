"""Read direct-route counters without draining or acknowledging evidence."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

_TIMEOUT_SECONDS = 0.5


def resident_counter_snapshot(worker: Any, *, deadline_monotonic: float | None = None) -> Mapping[str, object] | None:
    # Installed qualification can also drive a prior release of the Python worker.
    legacy = getattr(getattr(worker, "hook_counters", None), "snapshot", None)
    if callable(legacy):
        observed = legacy()
        return observed if isinstance(observed, Mapping) else None

    guard_home = getattr(worker, "guard_home", None)
    if not isinstance(guard_home, Path):
        return None
    started = time.monotonic()
    deadline = started + _TIMEOUT_SECONDS
    if deadline_monotonic is not None:
        deadline = min(deadline, deadline_monotonic)
    if deadline <= started:
        return None
    try:
        # The offline judge imports this module without an installed runtime.
        from codex_plugin_scanner.guard.native_resident_client import native_resident_client_request
        from codex_plugin_scanner.guard.native_runtime import _isolated_environment, native_runtime_status
        from codex_plugin_scanner.guard.strict_json_pairs import unique_json_object

        status = native_runtime_status(deadline_monotonic=deadline)
        remaining = deadline - time.monotonic()
        if not status.available or not status.compatible or status.identity is None or remaining <= 0:
            return None
        budget_ms = max(1, int(remaining * 1_000))
        request = {
            "operation": "hook_direct_evidence_commit",
            "deadline_budget_ms": budget_ms,
            "request": {
                "guard_home": str(guard_home),
                "batch": {"budget_ms": budget_ms, "shutdown": False, "observe_only": True},
            },
        }
        reply = native_resident_client_request(
            executable=status.identity.path,
            guard_home=guard_home,
            environment=_isolated_environment(),
            payload=json.dumps(request, separators=(",", ":")).encode("utf-8"),
            timeout_seconds=remaining,
            deadline_monotonic=deadline,
            diagnostic=True,
        )
        if not reply:
            return None
        page = json.loads(reply, object_pairs_hook=unique_json_object)
    except (ImportError, OSError, RuntimeError, ValueError):
        return None
    if not isinstance(page, dict) or page.get("schema") != "guard-hook-direct-evidence-batch.v1":
        return None
    epoch = page.get("epoch")
    counters = page.get("counters")
    if (
        not isinstance(epoch, str)
        or not epoch
        or not isinstance(counters, dict)
        or counters.get("schema") != "guard-hook-direct-route-counters.v1"
        or not isinstance(counters.get("by_harness"), dict)
    ):
        return None
    by_harness = counters["by_harness"]
    # The runtime leaves this table out until a contained run asks its question.
    receipt_only = counters.get("receipt_only", {})
    if not isinstance(receipt_only, dict) or any(
        not isinstance(outcomes, dict) or any(type(count) is not int or count < 0 for count in outcomes.values())
        for outcomes in (*by_harness.values(), *receipt_only.values())
    ):
        return None
    observed = {"epoch": epoch, "resident": by_harness}
    return {**observed, "receipt_only": receipt_only} if receipt_only else observed
