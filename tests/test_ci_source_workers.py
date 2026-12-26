"""Sharing the per-file identity work must never change what it finds."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from functools import partial
from pathlib import Path

import pytest

from scripts.ci import source_ids, source_workers

ROOT = Path(__file__).resolve().parents[1]


def _label(name: str, number: int) -> tuple[str, int, int]:
    return name, number * 2, os.getpid()


def _stat(name: str) -> os.stat_result:
    return os.lstat(name)


def _refuse(number: int) -> int:
    if number == 7:
        raise source_ids.SourceIdentityError("source identity changed")
    if number == 9:
        raise FileNotFoundError(2, "gone", "nine")
    return number


def _die_in_a_worker(parent: int, number: int) -> int:
    if os.getpid() != parent:
        os.kill(os.getpid(), signal.SIGTERM)
    return number


def _date_then_die(
    parent: int, change: str, root: Path, name: str, observed: source_ids.Observation, date: float
) -> None:
    _DATE(root, name, observed, date)
    if os.getpid() != parent and name == "d/f7":
        if change:
            (root / change).write_text("changed", encoding="utf-8")
        os.kill(os.getpid(), signal.SIGTERM)


_DATE = source_ids._touch_source


def _share_everything(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(source_workers, "SMALLEST_SHARED", 1)
    monkeypatch.setattr(source_workers.os, "cpu_count", lambda: 3)


def test_shared_results_keep_their_order(monkeypatch: pytest.MonkeyPatch) -> None:
    _share_everything(monkeypatch)
    # Around twelve calls, three workers with four parts each stop getting equal parts.
    for count in (1, 2, 11, 12, 13, 100):
        results = source_workers.call_each(_label, [(str(number), number) for number in range(count)])
        assert [result[:2] for result in results] == [(str(number), number * 2) for number in range(count)]
        assert os.getpid() not in {result[2] for result in results}


def test_the_first_refusal_in_a_worker_is_raised_here(monkeypatch: pytest.MonkeyPatch) -> None:
    _share_everything(monkeypatch)
    for first, error in ((0, source_ids.SourceIdentityError), (8, FileNotFoundError)):
        with pytest.raises(error):
            source_workers.call_each(_refuse, [(number,) for number in range(first, 40)])


def test_a_worker_reports_every_identity_field(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _share_everything(monkeypatch)
    (tmp_path / "file").write_text("content", encoding="utf-8")
    (info,) = source_workers.call_each(_stat, [(str(tmp_path / "file"),)])
    assert source_ids._identity(info) == source_ids._identity(os.lstat(tmp_path / "file"))


def test_a_dead_worker_leaves_the_work_to_this_process(monkeypatch: pytest.MonkeyPatch) -> None:
    if os.name == "nt":
        pytest.skip("ends the worker with a POSIX signal")
    _share_everything(monkeypatch)
    calls = [(number,) for number in range(20)]
    assert source_workers.call_each(partial(_die_in_a_worker, os.getpid()), calls) == list(range(20))


def test_a_worker_lost_while_dating_keeps_the_saved_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if os.name == "nt":
        pytest.skip("ends the worker with a POSIX signal")
    for change in ("", "d/f3"):
        root = (tmp_path / f"checkout{change[2:]}").resolve()
        (root / "d").mkdir(parents=True)
        for number in range(40):
            (root / f"d/f{number}").write_text(str(number), encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
        profile = root / "rust/target/debug"
        (profile / ".fingerprint").mkdir(parents=True)
        source_ids.record(root, profile)
        with monkeypatch.context() as patch:
            _share_everything(patch)
            patch.setattr(source_ids, "_touch_source", partial(_date_then_die, os.getpid(), change))
            if change:
                with pytest.raises(source_ids.SourceIdentityError, match="source changed before dating"):
                    source_ids.date_sources(root, [profile])
                continue
            assert source_ids.date_sources(root, [profile]) >= 41
        assert {path.stat().st_mtime for path in (root / "d").iterdir()} == {source_ids.UNCHANGED}


def test_small_batches_start_no_process(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(source_workers, "ProcessPoolExecutor", None)
    assert source_workers.call_each(_label, []) == []
    assert source_workers.call_each(_label, [("a", 1)]) == [("a", 2, os.getpid())]


def test_a_large_checkout_gets_the_same_ids_from_every_entry_point(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = tmp_path / "checkout"
    count = source_workers.SMALLEST_SHARED + 50
    for number in range(count):
        path = checkout / f"rust/d{number % 40}/f{number}.rs"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"file {number}", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(checkout)], check=True)
    subprocess.run(["git", "-C", str(checkout), "add", "-A"], check=True)
    (checkout / "rust/d1/untracked.rs").write_text("new", encoding="utf-8")
    (checkout / "rust/d2/f2.rs").unlink()
    ids = source_ids.file_ids(checkout)
    with monkeypatch.context() as alone:
        alone.setattr(source_workers, "worker_count", lambda _calls: 1)
        assert source_ids.file_ids(checkout) == ids
    assert list(ids) == sorted(ids)
    assert len(ids) == count
    assert "rust/d1/untracked.rs" in ids and "rust/d2/f2.rs" not in ids


def test_the_program_shares_the_work_when_run_as_a_script(tmp_path: Path) -> None:
    # Spawned workers import the main module again, so both ways to start it count.
    for index, start in enumerate((["-m", "scripts.ci.source_ids"], [str(ROOT / "scripts/ci/source_ids.py")])):
        snapshot = tmp_path / f"{index}.json"
        subprocess.run(
            [sys.executable, *start, "--snapshot", str(snapshot), "src/**", "tests/**"], cwd=ROOT, check=True
        )
        assert json.loads(snapshot.read_text(encoding="utf-8"))["reusable"] is True
