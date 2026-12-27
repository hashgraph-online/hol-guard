from __future__ import annotations

import time
from pathlib import Path

from tests.daemon_recovery_lock_support import LOCK_TIMEOUT, hold_recovery_lock, native_recovery_without_launch


def test_recovery_worker_thread_lock_timeout_is_bounded(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    with hold_recovery_lock(guard_home):
        started = time.monotonic()
        answer = native_recovery_without_launch(guard_home, 250)
        assert answer == {"error": LOCK_TIMEOUT, "kind": "runtime", "code": "daemon_unavailable"}
        # The 250ms native budget excludes launching the selected runtime.
        # Leave room for slow CI startup, but not its normal 14s start deadline.
        assert time.monotonic() - started < 5.0
