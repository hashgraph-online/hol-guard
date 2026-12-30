"""Version-bound daemon launch handoff; the native runtime owns the route."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any


def managed_launch(
    guard_home: Path,
    plan: Mapping[str, Any],
    facts: Callable[[], Mapping[str, object]],
) -> tuple[str | None, Callable[[], str] | None]:
    """Send a version-bound operation and retain its launch for an explicit handoff."""
    from . import native_daemon_manage as manager
    from .mdm.runtime_request import runtime_offers
    from .native_hook_availability import projected_route

    feature = plan["feature"]
    if (
        manager.desktop_preflight_requested()
        or manager._start_lock_held(guard_home)
        or not runtime_offers(feature, runtime_version=manager.__version__)
    ):
        return None, None
    launch: Mapping[str, object] | None = None
    prepared = False

    def extra() -> Mapping[str, object]:
        nonlocal launch
        if launch is None:
            launch = manager._ensure_request_extra(guard_home, home_dir=None)
        return launch

    def args() -> Mapping[str, object]:
        nonlocal prepared
        prepared = True
        return facts()

    timeout = manager._default_guard_daemon_start_timeout()
    deadline = manager.time.monotonic() + timeout
    answer = manager._daemon_manage(
        plan["operation"],
        guard_home,
        deadline=deadline,
        allow_windows_breakaway=True,
        extra=extra,
        args=args,
        extra_features=(feature,),
    )
    key = plan["output"]
    output = answer.get(key) if answer is not None else None
    route = projected_route(
        plan["handoff"],
        {},
        {
            "$prepared": prepared or launch is not None,
            "$missing": answer is None,
            "$defer": answer == plan["defer"],
            "$completed": isinstance(output, str) and answer == {**plan["completed"], key: output},
        },
    )
    if route == "legacy":
        if launch is None:
            return None, None
        # Resume after the path query with a fresh budget, without preparing
        # the trust cache or staging a durable executable a second time.
        ready = launch
        return None, lambda: manager._ensure_daemon_launch(guard_home, manager.time.monotonic() + timeout, ready)
    if route == "deliver" and isinstance(output, str):
        if launch is not None and launch.get("background_maintenance") is True:
            manager._schedule_maintenance(guard_home)
        return output, None
    if answer is not None and answer.get("error"):
        manager._daemon_url_from_answer(answer, deadline)
    raise RuntimeError(plan["unconfirmed"])
