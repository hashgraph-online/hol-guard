"""Client transport for the native managed Claude SessionStart operation."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from pathlib import Path

from ..version import __version__
from . import native_daemon_manage as manager


def claude_session_start(
    guard_home: Path,
    facts: Callable[[], Mapping[str, object]],
) -> tuple[str | None, Callable[[], str] | None]:
    """Return native output or a compatibility starter with the captured launch facts."""
    from .mdm.runtime_request import runtime_offers

    feature = "claude-session-start-managed-v1"
    if manager.desktop_preflight_requested() or manager._start_lock_held(guard_home):
        return None, None
    # Force mode can admit a development runtime with a different package
    # version. It cannot attest this install for the composed refresh.
    if not runtime_offers(feature, runtime_version=__version__):
        return None, None
    prepared = False
    launch: Mapping[str, object] | None = None

    def request_launch() -> Mapping[str, object]:
        nonlocal launch
        launch = manager._ensure_request_extra(guard_home, home_dir=None)
        return launch

    def request_args() -> Mapping[str, object]:
        nonlocal prepared
        payload = facts()
        prepared = True
        return payload

    start_timeout = manager._default_guard_daemon_start_timeout()
    deadline = time.monotonic() + start_timeout
    answer = manager._daemon_manage(
        "claude_session_start",
        guard_home,
        deadline=deadline,
        allow_windows_breakaway=True,
        extra=request_launch,
        args=request_args,
        extra_features=(feature,),
    )
    if answer is None and launch is None and not prepared:
        return None, None
    if answer == {"status": "compatibility"}:
        if launch is None:
            return None, None
        # Preparing the launch may initialize the trust cache or stage a
        # durable runtime. Reuse that preparation after the legacy path query,
        # with the same start window as a normal legacy ensure.
        ready = launch
        return None, lambda: manager._ensure_daemon_launch(guard_home, time.monotonic() + start_timeout, ready)
    if answer is not None and answer.get("status") == "completed" and isinstance(output := answer.get("output"), str):
        if launch is not None and launch.get("background_maintenance") is True:
            manager._schedule_maintenance(guard_home)
        return output, None
    if answer is not None and answer.get("error"):
        manager._daemon_url_from_answer(answer, deadline)
    raise RuntimeError("Guard did not confirm the managed Claude SessionStart result.")
