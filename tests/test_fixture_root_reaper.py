from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.fixture_root_reaper import (
    OWNER_FILE,
    UNOWNED_STALE_SECONDS,
    claim_fixture_root,
    owner_record,
    reap_abandoned_roots,
)

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the reaper requires POSIX process tools")


@pytest.mark.parametrize("name", ["home", "home/guard-gate-fixtures"])
def test_claim_rejects_redirected_fixture_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    target = tmp_path / "outside"
    target.mkdir(mode=0o700)
    link = tmp_path / name
    link.parent.mkdir(mode=0o700, exist_ok=True)
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(PermissionError):
        claim_fixture_root("reaper-case-")
    assert not list(target.iterdir())


def test_home_does_not_inherit_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    checkout = home / "checkout"
    (checkout / ".git").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(checkout)
    root = claim_fixture_root("reaper-case-")
    assert root.is_relative_to(home.resolve())
    assert not any((parent / ".git").exists() for parent in root.parents)
    assert root.parent.stat().st_mode & 0o077 == 0


def _dead_pid() -> int:
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()
    return child.pid


def _sleeper_naming(root: Path) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(120)", str(root / "guard-home")],
        start_new_session=True,
    )


def test_a_killed_runs_root_and_runtimes_are_reaped(tmp_path: Path) -> None:
    abandoned = tmp_path / "reaper-case-dead"
    abandoned.mkdir()
    (abandoned / OWNER_FILE).write_text(str(_dead_pid()), encoding="utf-8")
    leftover = _sleeper_naming(abandoned)
    try:
        assert reap_abandoned_roots("reaper-case-", str(tmp_path)) == [abandoned]
        assert leftover.wait(timeout=10) != 0
        assert not abandoned.exists()
    finally:
        if leftover.poll() is None:
            leftover.kill()


def test_a_live_runs_root_and_runtimes_are_kept(tmp_path: Path) -> None:
    live = tmp_path / "reaper-case-live"
    live.mkdir()
    (live / OWNER_FILE).write_text(owner_record(os.getpid()), encoding="utf-8")
    runtime = _sleeper_naming(live)
    try:
        assert reap_abandoned_roots("reaper-case-", str(tmp_path)) == []
        assert runtime.poll() is None
        assert live.exists()
    finally:
        runtime.kill()


def test_an_unowned_root_is_kept_until_it_is_stale(tmp_path: Path) -> None:
    recent = tmp_path / "reaper-case-recent"
    recent.mkdir()
    old = tmp_path / "reaper-case-old"
    old.mkdir()
    stale = time.time() - UNOWNED_STALE_SECONDS - 60
    os.utime(old, (stale, stale))
    assert reap_abandoned_roots("reaper-case-", str(tmp_path)) == [old]
    assert recent.exists()


def test_a_sibling_root_sharing_a_prefix_is_not_touched(tmp_path: Path) -> None:
    abandoned = tmp_path / "reaper-case-a"
    abandoned.mkdir()
    (abandoned / OWNER_FILE).write_text(str(_dead_pid()), encoding="utf-8")
    sibling = tmp_path / "reaper-case-ab"
    sibling.mkdir()
    (sibling / OWNER_FILE).write_text(owner_record(os.getpid()), encoding="utf-8")
    runtime = _sleeper_naming(sibling)
    try:
        assert reap_abandoned_roots("reaper-case-", str(tmp_path)) == [abandoned]
        assert runtime.poll() is None
    finally:
        runtime.kill()


def test_a_claimed_root_records_its_owner(tmp_path: Path) -> None:
    root = claim_fixture_root("reaper-claim-", str(tmp_path))
    assert (root / OWNER_FILE).read_text(encoding="utf-8") == owner_record(os.getpid())


def test_a_reused_owner_pid_does_not_keep_an_abandoned_root(tmp_path: Path) -> None:
    reused = tmp_path / "reaper-case-reused"
    reused.mkdir()
    # This process's pid, but a start time no live process under it has.
    (reused / OWNER_FILE).write_text(f"{os.getpid()} Thu Jan  1 00:00:00 1970", encoding="utf-8")
    assert reap_abandoned_roots("reaper-case-", str(tmp_path)) == [reused]
