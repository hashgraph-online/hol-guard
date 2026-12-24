"""Shared fixture inputs are built once and handed out as private copies."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.shared_setup_store import build_once, completed_files, copy_missing, prepared_packs, shared_root

ROOT = Path(__file__).resolve().parents[1]


def _packs(tmp_path: Path, name: str) -> Path:
    packs = tmp_path / name
    packs.mkdir()
    return packs


@pytest.mark.skipif(os.name == "nt", reason="Windows workers keep separate builds")
def test_two_processes_share_one_build(tmp_path):
    program = (
        "import sys, time\nfrom pathlib import Path\nfrom tests.shared_setup_store import build_once\n"
        "def build(folder):\n    time.sleep(0.3)\n    return {'folder': str(folder)}\n"
        "print(build_once(Path(sys.argv[1]), 'inventory', build)['folder'])\n"
    )
    command = [sys.executable, "-c", program, str(tmp_path)]
    workers = [subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, text=True) for _ in range(3)]
    folders = {worker.communicate(timeout=30)[0].strip() for worker in workers}
    assert [worker.returncode for worker in workers] == [0, 0, 0]
    assert len(folders) == 1
    assert len([path for path in tmp_path.iterdir() if path.is_dir()]) == 1


def test_a_failed_build_is_not_recorded(tmp_path):
    def broken(folder):
        raise ValueError("synthetic build failure")

    with pytest.raises(ValueError, match="synthetic build failure"):
        build_once(tmp_path, "inventory", broken)
    assert build_once(tmp_path, "inventory", lambda folder: {"value": 1}) == {"value": 1}


def test_each_selection_is_prepared_once_and_copied_privately(tmp_path):
    root = _packs(tmp_path, "shared")
    prepared = []

    def home(name, key):
        packs = _packs(tmp_path, name)

        def prepare():
            prepared.append((key, completed_files(packs)))
            (packs / "objects").mkdir(exist_ok=True)
            (packs / "objects" / f"{key}.json").write_text(key)
            (packs / ".cache-lease").write_text("0")
            return {"program_digest": key}

        return packs, prepared_packs(root, [key], packs, prepare)

    first, metadata = home("first", "a")
    second, repeated = home("second", "a")
    third, other = home("third", "b")

    # The second selection starts from the files the first one fetched.
    assert prepared == [("a", []), ("b", ["objects/a.json"])]
    assert metadata == repeated == {"program_digest": "a"}
    assert other == {"program_digest": "b"}
    assert completed_files(second) == ["objects/a.json"]
    assert completed_files(third) == ["objects/a.json", "objects/b.json"]
    assert not (second / ".cache-lease").exists()
    (first / "objects/a.json").write_text("changed by one test")
    assert (second / "objects/a.json").read_text() == "a"
    assert (second / "objects/a.json").stat().st_nlink == 1


def test_a_copy_cut_short_is_not_taken_for_a_finished_file(tmp_path, monkeypatch):
    source, shared = _packs(tmp_path, "source"), _packs(tmp_path, "shared")
    (source / "pack.json").write_text("complete")

    def cut_short(_source, target):
        Path(target).write_text("comp")
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr("tests.shared_setup_store.shutil.copy2", cut_short)
        with pytest.raises(OSError, match="disk full"):
            copy_missing(source, shared, ["pack.json"])
    assert completed_files(shared) == []
    copy_missing(source, shared, ["pack.json"])
    assert (shared / "pack.json").read_text() == "complete"


def test_a_failed_preparation_is_retried(tmp_path):
    root = _packs(tmp_path, "shared")

    def broken():
        raise ValueError("synthetic refusal")

    with pytest.raises(ValueError, match="synthetic refusal"):
        prepared_packs(root, ["a"], _packs(tmp_path, "first"), broken)
    assert prepared_packs(root, ["a"], _packs(tmp_path, "second"), lambda: {"x": "y"}) == {"x": "y"}


def test_only_workers_of_the_same_run_share_a_folder(tmp_path, monkeypatch):
    worker = tmp_path / "popen-gw0"
    worker.mkdir()
    factory = SimpleNamespace(getbasetemp=lambda: worker)
    monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
    assert shared_root(factory, "packs") == worker / "packs"
    monkeypatch.setenv("PYTEST_XDIST_WORKER", "gw0")
    assert shared_root(factory, "packs") == (worker if os.name == "nt" else tmp_path) / "packs"
