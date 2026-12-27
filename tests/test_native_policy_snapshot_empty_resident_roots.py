"""A fresh resident ACK is valid after stop leaves only empty scope roots."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_harness_postures as posture
from codex_plugin_scanner.guard.codex_hook_launch_runtime import BoundedHookProcessResult
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.store import GuardStore

from .native_resident_confirmation_support import resident_confirmed


@pytest.fixture
def publisher(tmp_path: Path):
    publisher = NativePolicySnapshotPublisher(store=GuardStore(tmp_path / "guard"))
    state = publisher.guard_home / "native-runtime"
    state.mkdir(mode=0o700, exist_ok=True)
    (state / "resident-v3-1234567890abcdef").mkdir(mode=0o700)
    try:
        yield publisher
    finally:
        publisher.close()


def generation(publisher, value: int = 7) -> Path:
    path = publisher.guard_home / "native-runtime" / "resident-v3-1234567890abcdef" / f"generation-{value:020d}.json"
    path.write_text("{}", encoding="utf-8")
    return path


def confirm(publisher, before, acknowledged: int = 7):
    observed = publisher._current_resident_fingerprint()
    accepted = resident_confirmed(
        publisher.guard_home,
        before=before,
        observed=observed,
        resident_generation=acknowledged,
        directory=publisher._resident_directory_fingerprint(),
    )
    return observed, observed if accepted else None


def test_first_generation_after_contained_stop_is_accepted_in_one_publication(publisher):
    before = publisher._current_resident_fingerprint()
    assert len(before) == 1 and "/" not in before[0][0]
    generation(publisher)
    observed, accepted = confirm(publisher, before)
    assert accepted == observed


def test_native_posture_commit_passes_resident_observations(publisher, monkeypatch: pytest.MonkeyPatch):
    before = publisher._current_resident_fingerprint()
    generation(publisher)
    observations = {
        "before": before,
        "observed": publisher._current_resident_fingerprint(),
        "directory": publisher._resident_directory_fingerprint(),
        "resident_generation": 7,
    }

    def native(_path: Path, args: tuple[str, ...], *, input_text: str, **_kwargs: object) -> BoundedHookProcessResult:
        assert args == ("policy-snapshot-commit-postures", "--stdin")
        assert json.loads(input_text)["resident_confirmation"] == json.loads(json.dumps(observations))
        return BoundedHookProcessResult(0, '{"resident_changed":true}', False, False)

    monkeypatch.setattr(posture, "_run_native_process_result", native)
    with pytest.raises(NativePolicySnapshotError, match=r"^native_policy_snapshot_resident_changed$"):
        posture.commit_native_harness_postures(
            publisher.guard_home / "runtime",
            publisher.guard_home,
            generation=5,
            policy_digest="0" * 64,
            postures={},
            watch_ends=(None, {}),
            resident_confirmation=observations,
        )


@pytest.mark.parametrize("acknowledged", [1, 6, 8])
def test_empty_roots_do_not_accept_a_stale_or_future_ack(publisher, acknowledged):
    before = publisher._current_resident_fingerprint()
    generation(publisher)
    assert confirm(publisher, before, acknowledged)[1] is None


def test_replacing_an_observed_live_generation_still_rejects_the_ack(publisher):
    old = generation(publisher, 6)
    before = publisher._current_resident_fingerprint()
    old.unlink()
    generation(publisher)
    assert confirm(publisher, before)[1] is None


def test_metadata_change_to_existing_generation_still_rejects_the_ack(publisher):
    path = generation(publisher)
    before = publisher._current_resident_fingerprint()
    path.write_text('{"changed":true}', encoding="utf-8")
    assert confirm(publisher, before)[1] is None


def test_empty_root_case_still_rechecks_generation_after_ack(publisher):
    before = publisher._current_resident_fingerprint()
    path = generation(publisher)
    observed = publisher._current_resident_fingerprint()
    directory = publisher._resident_directory_fingerprint()
    path.write_text('{"changed-after-ack":true}', encoding="utf-8")
    assert not resident_confirmed(
        publisher.guard_home, before=before, observed=observed, resident_generation=7, directory=directory
    )


def test_empty_root_case_still_rechecks_runtime_directory_after_ack(publisher):
    before = publisher._current_resident_fingerprint()
    generation(publisher)
    observed = publisher._current_resident_fingerprint()
    directory = publisher._resident_directory_fingerprint()
    state = publisher.guard_home / "native-runtime"
    (state / "unexpected-new-root").mkdir()
    metadata = state.stat()
    assert directory is not None
    os.utime(state, ns=(metadata.st_atime_ns, directory[0] + 1_000_000_000))
    assert publisher._resident_directory_fingerprint() != directory
    assert not resident_confirmed(
        publisher.guard_home, before=before, observed=observed, resident_generation=7, directory=directory
    )


def test_empty_root_case_cannot_change_scope(publisher):
    before = publisher._current_resident_fingerprint()
    generation(publisher)
    state = publisher.guard_home / "native-runtime"
    (state / "resident-v3-1234567890abcdef").rename(state / "resident-v3-fedcba0987654321")
    assert confirm(publisher, before)[1] is None


def test_changed_empty_directory_without_a_generation_cannot_open_readiness(publisher):
    before = publisher._current_resident_fingerprint()
    scope = publisher.guard_home / "native-runtime" / "resident-v3-1234567890abcdef"
    (scope / "not-a-generation").write_text("unused", encoding="utf-8")
    metadata = scope.stat()
    os.utime(scope, ns=(metadata.st_atime_ns, before[0][1] + 1_000_000_000))
    assert publisher._current_resident_fingerprint() != before
    assert confirm(publisher, before)[1] is None


def test_unchanged_live_generation_remains_accepted(publisher):
    generation(publisher)
    before = publisher._current_resident_fingerprint()
    observed, accepted = confirm(publisher, before)
    assert accepted == observed
