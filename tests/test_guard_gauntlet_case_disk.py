from __future__ import annotations

import os
from pathlib import Path

from ci.gauntlet import case_disk


def _case_root(tmp_path: Path) -> Path:
    root = tmp_path / "case-01"
    runtime = root / "guard-home" / "native-exec" / "hol-guard-runtime-abc"
    runtime.mkdir(parents=True)
    (runtime / "hol-guard-runtime").write_bytes(b"r" * (case_disk.OVERSIZE_BYTES + 1))
    (root / "guard-home" / "guard.db").write_bytes(b"db")
    (root / "guard-home" / "native-runtime" / "command-packs").mkdir(parents=True)
    (root / "guard-home" / "native-runtime" / "command-packs" / "pack.bin").write_bytes(b"p")
    (root / "private-evidence" / "agent").mkdir(parents=True)
    (root / "private-evidence" / "agent" / "models.db").write_bytes(b"m")
    (root / "private-evidence" / "omp.jsonl").write_text("{}\n")
    (root / "home" / ".nvm" / "bin").mkdir(parents=True)
    (root / "home" / ".nvm" / "bin" / "node").write_bytes(b"n" * (case_disk.OVERSIZE_BYTES + 1))
    (root / "home" / "project").mkdir()
    (root / "home" / "project" / "a.txt").write_text("a")
    return root


def test_copy_file_is_an_independent_file(tmp_path: Path) -> None:
    source = tmp_path / "node"
    source.write_bytes(b"host binary")
    source.chmod(0o755)
    target = tmp_path / "copy"
    case_disk.copy_file(source, target)
    assert target.read_bytes() == b"host binary"
    assert target.stat().st_mode & 0o777 == 0o755
    assert target.stat().st_ino != source.stat().st_ino
    target.write_bytes(b"changed")
    assert source.read_bytes() == b"host binary"


def test_copy_file_replaces_nothing_it_did_not_create(tmp_path: Path) -> None:
    source = tmp_path / "a"
    source.write_bytes(b"new")
    target = tmp_path / "b"
    target.write_bytes(b"old")
    case_disk.copy_file(source, target)
    assert target.read_bytes() == b"new"


def test_passed_case_keeps_only_small_logs(tmp_path: Path) -> None:
    root = _case_root(tmp_path)
    case_disk.slim_case_root(root, passed=True)
    assert sorted(path.name for path in root.iterdir()) == ["private-evidence"]
    assert [path.name for path in (root / "private-evidence").iterdir()] == ["omp.jsonl"]


def test_failed_case_keeps_diagnosis_and_drops_heavy_files(tmp_path: Path) -> None:
    root = _case_root(tmp_path)
    case_disk.slim_case_root(root, passed=False)
    assert not (root / "guard-home" / "native-exec").exists()
    assert not (root / "private-evidence" / "agent").exists()
    assert not (root / "guard-home" / "native-runtime" / "command-packs").exists()
    assert not (root / "home" / ".nvm" / "bin" / "node").exists()
    assert (root / "guard-home" / "guard.db").read_bytes() == b"db"
    assert (root / "home" / "project" / "a.txt").read_text() == "a"
    assert (root / "private-evidence" / "omp.jsonl").exists()


def test_keep_variable_leaves_the_case_alone(tmp_path: Path, monkeypatch) -> None:
    root = _case_root(tmp_path)
    monkeypatch.setenv(case_disk.KEEP_ENV, "1")
    case_disk.slim_case_root(root, passed=True)
    assert (root / "guard-home" / "native-exec").is_dir()


def test_slimming_never_follows_a_link_out_of_the_case(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep")
    root = _case_root(tmp_path)
    (root / "home" / "link").symlink_to(outside)
    case_disk.slim_case_root(root, passed=False)
    assert (outside / "keep.txt").read_text() == "keep"
    case_disk.slim_case_root(root, passed=True)
    assert (outside / "keep.txt").read_text() == "keep"
    assert os.path.isdir(outside)


def test_slimming_never_follows_a_linked_parent_out_of_the_case(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    (outside / "native-exec").mkdir(parents=True)
    (outside / "native-exec" / "keep").write_text("keep")
    (outside / "agent").mkdir()
    (outside / "agent" / "keep").write_text("keep")
    (outside / "notes.txt").write_text("keep")
    root = tmp_path / "case-02"
    root.mkdir()
    (root / "guard-home").symlink_to(outside)
    (root / "private-evidence").symlink_to(outside)
    case_disk.slim_case_root(root, passed=False)
    case_disk.slim_case_root(root, passed=True)
    assert (outside / "native-exec" / "keep").exists()
    assert (outside / "agent" / "keep").exists()
    assert (outside / "notes.txt").exists()


def test_failed_case_keeps_a_large_guard_database(tmp_path: Path) -> None:
    root = _case_root(tmp_path)
    (root / "guard-home" / "guard.db").write_bytes(b"d" * (case_disk.OVERSIZE_BYTES + 1))
    (root / "guard-home" / "guard.db-wal").write_bytes(b"w" * (case_disk.OVERSIZE_BYTES + 1))
    case_disk.slim_case_root(root, passed=False)
    assert (root / "guard-home" / "guard.db").exists()
    assert (root / "guard-home" / "guard.db-wal").exists()
