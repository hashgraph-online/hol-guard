"""A file written beside the resident must not cost the answer the resident just gave."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import pytest

import codex_plugin_scanner.guard.native_policy_snapshot_publisher as publisher_module
from codex_plugin_scanner.guard import native_policy_snapshot_publication as publication
from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.store import GuardStore

from .native_policy_snapshot_test_fixtures import _DeterministicClock, _status

pytestmark = pytest.mark.usefixtures("simulated_native_posture_transport")

_SCOPE = "resident-v3-1234567890abcdef"


class _Publish:
    """One publication whose resident has answered, and what happens during each commit."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        clock = _DeterministicClock()
        self.publisher = NativePolicySnapshotPublisher(
            store=GuardStore(tmp_path / "guard-home"),
            client_request=lambda **_kwargs: b"unused",
            wall_clock=clock.wall_time,
            monotonic_clock=clock.monotonic_time,
        )
        self.state = self.publisher.guard_home / "native-runtime"
        self.state.mkdir(mode=0o700, exist_ok=True)
        (self.state / _SCOPE).mkdir(mode=0o700)
        self.generation = self.state / _SCOPE / f"generation-{7:020d}.json"
        self.generation.write_text("{}", encoding="utf-8")
        self.controls: dict[str, object] = {}
        self.commits = 0
        self.ready = False
        self.publisher._compiled_watch_ends = (None, {})
        monkeypatch.setattr(self.publisher, "_live_resident_scope", lambda: _SCOPE)
        monkeypatch.setattr(self.publisher, "_compiled_command_extensions", lambda: dict(self.controls))
        monkeypatch.setattr(
            self.publisher,
            "_publication_context",
            lambda **_: (_status().identity, None, b"key", {}, {}, lambda **_kwargs: b"unused"),
        )
        snapshot = {
            "generation": 7,
            "policy_digest": "b" * 64,
            "config_digest": "c" * 64,
            "mode": "enforce",
            "expires_at_ms": int(clock.wall * 1_000) + 60_000,
        }
        monkeypatch.setattr(publisher_module, "_publish_snapshot_v3", lambda **_kwargs: (snapshot, 7))
        self.monkeypatch = monkeypatch

    def move_folder(self) -> None:
        """What another publisher does: replace a file of its own in the shared folder."""

        moved = self.state.stat()
        (self.state / "policy-snapshot-publisher-v3.pending.json").write_text("{}", encoding="utf-8")
        os.utime(self.state, ns=(moved.st_atime_ns, moved.st_mtime_ns + 1_000_000_000))

    def run(self, during: Callable[[int], None]) -> None:
        commit = publication.commit_native_harness_postures

        def interrupted(*args: object, **kwargs: object) -> object:
            self.commits += 1
            during(self.commits)
            return commit(*args, **kwargs)  # type: ignore[arg-type]

        self.monkeypatch.setattr(publication, "commit_native_harness_postures", interrupted)
        try:
            self.publisher._publish_once()
            self.ready = self.publisher.is_ready()
        finally:
            self.publisher.close()


@pytest.fixture
def publish(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Publish:
    return _Publish(tmp_path, monkeypatch)


def test_a_file_written_beside_the_resident_keeps_its_answer(publish: _Publish) -> None:
    publish.run(lambda commit: publish.move_folder() if commit == 1 else None)
    assert publish.publisher.last_error is None
    assert publish.ready is True
    assert publish.commits == 2


def test_a_replaced_resident_still_loses_its_answer(publish: _Publish) -> None:
    def replaced(_commit: int) -> None:
        publish.generation.write_text('{"another":"resident"}', encoding="utf-8")
        publish.move_folder()

    publish.run(replaced)
    assert publish.publisher.last_error == "native_policy_snapshot_resident_changed"
    assert publish.ready is False
    assert publish.commits == 1


def test_a_second_resident_beside_the_first_loses_the_answer(publish: _Publish) -> None:
    def joined(_commit: int) -> None:
        publish.generation.with_name(f"generation-{8:020d}.json").write_text("{}", encoding="utf-8")
        publish.move_folder()

    publish.run(joined)
    assert publish.publisher.last_error == "native_policy_snapshot_resident_changed"
    assert publish.ready is False
    assert publish.commits == 1


def test_controls_changed_with_the_folder_are_read_again(publish: _Publish) -> None:
    def tightened(_commit: int) -> None:
        publish.controls = {"example": "blocked"}
        publish.move_folder()

    publish.run(tightened)
    assert publish.publisher.last_error == "native_command_control_binding_changed"
    assert publish.ready is False
    assert publish.commits == 1


def test_a_folder_that_never_settles_ends_in_the_ordinary_retry(publish: _Publish) -> None:
    publish.run(lambda _commit: publish.move_folder())
    assert publish.publisher.last_error == "native_policy_snapshot_resident_changed"
    assert publish.ready is False
    assert publish.commits == 5
