from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane_saved as saved
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import (
    direct_lane_integrity_key,
    with_direct_hook_state,
)
from tests.direct_lane_saved_support import published_fields

DIGEST = "e" * 64
STATE = {
    "backend": "encrypted-file",
    "cutover_complete": True,
    "degraded_reasons": [],
    "enforcement": "enforce",
    "generation": 3,
    "key_id": "synthetic:0707",
    "mode": "protected",
}
ENVIRONMENT_ONLY = {"exact_action_environment": {"HOME": "/home/dev", "PATH": "/usr/bin"}}


class _Store:
    def __init__(self, state: object = None, error: Exception | None = None) -> None:
        self.state = dict(STATE) if state is None else state
        self.error = error

    @contextmanager
    def _connect(self):
        yield object()

    def _load_policy_integrity_state(self, connection: object) -> object:
        if self.error is not None:
            raise self.error
        return self.state


def _environ(monkeypatch: pytest.MonkeyPatch, environ: dict[str, str]) -> None:
    # The daemon's own module, so pytest's bookkeeping in os.environ stays out.
    monkeypatch.setattr(saved, "os", SimpleNamespace(environ=environ))


@pytest.fixture(autouse=True)
def _daemon(monkeypatch: pytest.MonkeyPatch, native_hook_force: Path) -> None:
    monkeypatch.setattr(saved, "current_extension_control_binding_digest", lambda: DIGEST)
    _environ(monkeypatch, {"HOME": "/home/dev", "PATH": "/usr/bin"})


def test_the_state_binds_only_for_a_resident_that_answers_saved_decisions() -> None:
    assert (
        with_direct_hook_state(
            None, home_dir="", harness_postures={}, local_cli_block_rules=False, evidence_drain=False
        )
        is None
    )
    bound = published_fields(_Store())

    assert bound == {
        "exact_action_environment": {"HOME": "/home/dev", "PATH": "/usr/bin"},
        "exact_action_control_digest": DIGEST,
        "policy_integrity_state": STATE,
    }


@pytest.mark.parametrize(
    "state",
    [
        {**STATE, "extra": 1},
        {key: value for key, value in STATE.items() if key != "mode"},
        {key: value for key, value in STATE.items() if key != "generation"},
        {key: value for key, value in STATE.items() if key != "key_id"},
        {**STATE, "cutover_complete": 1},
        {**STATE, "generation": True},
        {**STATE, "generation": -1},
        {**STATE, "generation": 1 << 64},
        {**STATE, "key_id": 7},
        {**STATE, "mode": "pro\x85tected"},
        {**STATE, "backend": "x" * 257},
        {**STATE, "degraded_reasons": "keyring"},
        {**STATE, "degraded_reasons": ["r"] * 17},
        ["mode"],
    ],
)
def test_a_state_the_resident_rejects_leaves_the_review_to_the_daemon(state: object) -> None:
    bound = published_fields(_Store(state))

    # The environment still binds: the resident resolves a local CLI against
    # the daemon's home and PATH whether or not a saved decision is readable.
    assert bound == ENVIRONMENT_ONLY


@pytest.mark.parametrize("error", [OSError("gone"), sqlite3.OperationalError("locked"), ValueError("bad")])
def test_an_unreadable_state_leaves_the_review_to_the_daemon(error: Exception) -> None:
    assert published_fields(_Store(error=error)) == ENVIRONMENT_ONLY
    assert published_fields(object()) == ENVIRONMENT_ONLY


def test_the_local_cli_lane_keeps_its_environment_when_no_saved_decision_binds() -> None:
    # The resident resolves a workspace's custom local-CLI block rules against
    # the daemon's home and PATH (hook_direct_local_cli::local_launch). Without
    # the environment it defers every allowed PreToolUse back to the daemon, so
    # the environment has to bind even where no saved decision can, and the
    # proof a saved decision needs still stays with the daemon.
    for store in (_Store({**STATE, "mode": "pro\x85tected"}), _Store(error=OSError("gone"))):
        bound = published_fields(store)

        assert bound is not None and bound == ENVIRONMENT_ONLY
        assert "exact_action_control_digest" not in bound
        assert "policy_integrity_state" not in bound


def test_a_variable_removed_during_publication_defers_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    class ChangedEnvironment:
        def items(self):
            yield "HOME", "/guard"
            raise KeyError("PATH")

    monkeypatch.setattr(saved, "os", SimpleNamespace(environ=ChangedEnvironment()))
    assert published_fields(_Store()) == {}


def test_an_environment_the_resident_rejects_binds_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    for environment in ({"A=B": "x"}, {"": "x"}, {"A": "x\0"}, {f"V{index}": "x" for index in range(1025)}):
        _environ(monkeypatch, environment)
        assert published_fields(_Store()) == {}
    _environ(monkeypatch, {"BIG": "x" * 262_145})
    assert published_fields(_Store()) == {}


def test_helper_observes_only_lengths_and_delimiters_of_environment_entries() -> None:
    observed = {"exact_action_environment": {"NAME": "é", "A=B": "x\0"}}
    assert saved.saved_metadata(observed) == {"entries": [(4, 2, False, False, False), (3, 2, True, False, True)]}


def test_a_digest_the_resident_rejects_leaves_the_saved_decision_to_the_daemon(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _environ(monkeypatch, {"HOME": "/home/dev"})
    monkeypatch.setattr(saved, "current_extension_control_binding_digest", lambda: None)

    bound = published_fields(_Store())

    # Neither the digest nor the state binds, so the resident has no proof to
    # answer a saved decision with and the review stays with the daemon.
    assert bound == {"exact_action_environment": {"HOME": "/home/dev"}}


def test_the_integrity_key_also_binds_for_saved_decisions() -> None:
    class _Keyed:
        def _policy_integrity_secret_material(self, *, create: bool) -> tuple[bytes, str]:
            assert create is False
            return b"\x07" * 32, "synthetic:0707"

    assert direct_lane_integrity_key(_Keyed()) == (b"\x07" * 32, "synthetic:0707")


@pytest.mark.parametrize("failed_refresh", [False, True])
def test_windows_rechecks_saved_state_when_committed_wal_changes_have_the_same_stat(
    tmp_path, monkeypatch: pytest.MonkeyPatch, failed_refresh: bool
) -> None:
    class _RefreshingStore(_Store):
        calls = 0
        fail = False

        def _refresh_policy_integrity_state(self, connection, *, now, create_key):
            assert create_key is False
            self.calls += 1
            if self.fail:
                self.fail = False
                raise sqlite3.OperationalError("locked")

    class _Lane(saved.NativePolicySnapshotSavedStateMixin):
        guard_home = tmp_path
        _direct_lane_ack_target: tuple[int, str] | None = (1, "ack")
        rebinds = 0

        def __init__(self, store):
            self.store = store
            self._direct_lane_integrity_state = dict(STATE)

        def _rebind_direct_lane(self):
            self.rebinds += 1
            self._direct_lane_integrity_state = dict(self.store.state)

    store = _RefreshingStore()
    lane = _Lane(store)
    monkeypatch.setattr(saved, "os", SimpleNamespace(name="nt"))
    # A live Windows SQLite connection can reuse WAL pages while both files'
    # sizes and last-write timestamps remain unchanged after a committed write.
    monkeypatch.setattr(saved, "_database_stamp", lambda _home: ((1, 8192), (1, 12392)))
    lane._recheck_direct_lane_saved_state()
    assert (store.calls, lane.rebinds) == (1, 0)

    generation = STATE["generation"]
    assert isinstance(generation, int)
    store.state = {**STATE, "generation": generation + 1}
    store.fail = failed_refresh
    lane._recheck_direct_lane_saved_state()
    if failed_refresh:
        assert (store.calls, lane.rebinds) == (2, 0)
        lane._recheck_direct_lane_saved_state()
    assert lane.rebinds == 1
    assert lane._direct_lane_integrity_state == store.state

    # An unchanged state stays bound; a failed refresh must remain retryable.
    lane._recheck_direct_lane_saved_state()
    assert lane.rebinds == 1
    assert store.calls == (4 if failed_refresh else 3)
    store.state = {**store.state, "cutover_complete": 1}
    lane._recheck_direct_lane_saved_state()
    assert lane.rebinds == 2
    lane._direct_lane_ack_target = None
    lane._recheck_direct_lane_saved_state()
    assert store.calls == (5 if failed_refresh else 4)
