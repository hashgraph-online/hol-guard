"""A claimed retry that reaches the resident after its answer-by time claims nothing.

The harness has stopped waiting for that retry, so the Allow once it would
have used (the exact local-once allow or the approve-once behind it) answers
"pending" and stays for the next retry, which still spends it once.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

from codex_plugin_scanner.guard.native_hook_review_binding import native_review_settle
from codex_plugin_scanner.guard.store import GuardStore
from tests.test_native_review_reuse_fail_closed import (
    _ARTIFACT,
    _IDENTITY,
    _effects,
    _record_once,
    _resolved_allow,
)

_PAST_MS = 1
_FUTURE_MS = 2**62


def _claim(store: GuardStore, tmp_path: Path, spend_before_ms: int) -> str | None:
    return native_review_settle(
        store,
        harness="claude-code",
        artifact_id=_ARTIFACT,
        tool_name="Bash",
        launch_target="cat .env",
        workspace=tmp_path,
        identity=_IDENTITY,
        spend=True,
        claimed_saved_allow_hash=_IDENTITY,
        spend_before_ms=spend_before_ms,
    )


def test_a_late_claim_keeps_the_exact_once_approval(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _record_once(store, tmp_path)

    assert _claim(store, tmp_path, _PAST_MS) == "pending"
    assert _claim(store, tmp_path, _PAST_MS) == "pending"
    assert _claim(store, tmp_path, _FUTURE_MS) == "allowed"
    assert _claim(store, tmp_path, _PAST_MS) is None
    assert _claim(store, tmp_path, _FUTURE_MS) is None


def test_a_late_claim_keeps_the_approve_once_behind_it(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _resolved_allow(store, str(tmp_path))

    assert _claim(store, tmp_path, _PAST_MS) == "pending"
    assert _effects(store) == 0
    assert _claim(store, tmp_path, _FUTURE_MS) == "allowed"
    assert _effects(store) == 1
    assert _claim(store, tmp_path, _PAST_MS) is None


def test_a_late_claim_still_reports_keep_blocked(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _resolved_allow(store, str(tmp_path), action="block")

    assert _claim(store, tmp_path, _PAST_MS) == "blocked"
    assert _effects(store) == 0


def _claim_behind_a_held_write_lock(store: GuardStore, tmp_path: Path) -> str | None:
    """Claim in time while another writer holds the store past the deadline.

    A late claim first starts the resident, so the timed claim reaches the store
    well before its deadline and the wait happens on the write lock itself.
    """
    assert _claim(store, tmp_path, _PAST_MS) == "pending"
    holder = sqlite3.connect(store.path, isolation_level=None, check_same_thread=False)
    holder.execute("BEGIN IMMEDIATE")
    deadline_ms = int(time.time() * 1000) + 400

    def release() -> None:
        time.sleep(0.8)
        holder.execute("COMMIT")
        holder.close()

    releaser = threading.Thread(target=release)
    releaser.start()
    try:
        return _claim(store, tmp_path, deadline_ms)
    finally:
        releaser.join()


def test_a_claim_that_waits_out_its_deadline_on_the_lock_keeps_the_exact_once(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _record_once(store, tmp_path)

    assert _claim_behind_a_held_write_lock(store, tmp_path) == "pending"
    assert _claim(store, tmp_path, _FUTURE_MS) == "allowed"
    assert _claim(store, tmp_path, _FUTURE_MS) is None


def test_a_spend_that_waits_out_its_deadline_on_the_lock_keeps_the_approve_once(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _resolved_allow(store, str(tmp_path))

    assert _claim_behind_a_held_write_lock(store, tmp_path) == "pending"
    assert _effects(store) == 0
    assert _claim(store, tmp_path, _FUTURE_MS) == "allowed"
    assert _effects(store) == 1
