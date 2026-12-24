"""Cargo skips a crate only when every file it was built from is identical."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from scripts.ci import compiler_state, source_ids

PROFILE = Path("rust/target/release")
FILES = {
    ".gitignore": "target/\ngenerated.json\n",
    "rust/a/lib.rs": "a",
    "rust/a/data/one.txt": "1",
    "rust/a/data/two.txt": "2",
    "rust/b/lib.rs": "b",
    "docs/x.md": "x",
}


def _git(root: Path, *arguments: str) -> None:
    subprocess.run(["git", *arguments], cwd=root, check=True, capture_output=True)


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")


def _checkout(root: Path, files: dict[str, str]) -> Path:
    root.mkdir()
    _git(root, "init", "-q")
    _write(root, files)
    # Git keeps the same ids for staged files as for committed ones.
    _git(root, "add", "-A")
    return root


def _dated(root: Path) -> set[str]:
    names = [path.relative_to(root).as_posix() for path in root.rglob("*") if ".git" not in path.parts]
    return {name for name in names if (root / name).stat().st_mtime == source_ids.UNCHANGED}


def _saved_state(main: Path, pull_request: Path) -> None:
    (pull_request / PROFILE / ".fingerprint").mkdir(parents=True)
    source_ids.record(main, pull_request / PROFILE)


@pytest.fixture
def main(tmp_path: Path) -> Path:
    return _checkout(tmp_path / "main", FILES)


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    return _checkout(tmp_path / "pr", FILES)


def test_an_identical_checkout_is_dated_as_unchanged(main: Path, checkout: Path) -> None:
    _saved_state(main, checkout)
    assert source_ids.date_sources(checkout, [checkout / PROFILE]) == len(_dated(checkout))
    assert {*FILES, "rust/a", "rust/a/data"} <= _dated(checkout)


@pytest.mark.parametrize("staged", [True, False])
def test_changed_added_and_deleted_files_and_their_directories_look_new(
    main: Path, checkout: Path, staged: bool
) -> None:
    _write(checkout, {"rust/b/lib.rs": "changed", "rust/a/data/three.txt": "3"})
    (checkout / "rust/a/data/two.txt").unlink()
    if staged:
        _git(checkout, "add", "-A")
    # The checkout can be older than the state that finished saving after it.
    old = time.time() - 3600
    for name in ("rust", "rust/a", "rust/a/data", "rust/b", "rust/b/lib.rs", "rust/a/data/three.txt"):
        os.utime(checkout / name, (old, old))
    _saved_state(main, checkout)
    saved = json.loads((checkout / PROFILE / source_ids.RECORD).read_text(encoding="utf-8"))["time"]
    source_ids.date_sources(checkout, [checkout / PROFILE])
    assert _dated(checkout) == {".gitignore", "rust/a/lib.rs", "rust/a/data/one.txt", "docs", "docs/x.md"}
    for name in ("rust", "rust/a", "rust/a/data", "rust/b", "rust/b/lib.rs", "rust/a/data/three.txt"):
        assert (checkout / name).stat().st_mtime > saved


def test_generated_files_count_by_their_content(main: Path, checkout: Path) -> None:
    _write(main, {"rust/a/generated.json": "same", "rust/b/generated.json": "main"})
    _write(checkout, {"rust/a/generated.json": "same", "rust/b/generated.json": "other"})
    _saved_state(main, checkout)
    source_ids.date_sources(checkout, [checkout / PROFILE])
    assert "rust/a/generated.json" in _dated(checkout)
    assert not {"rust/b/generated.json", "rust/b"} & _dated(checkout)


def test_every_state_side_by_side_has_to_match(main: Path, checkout: Path) -> None:
    _saved_state(main, checkout)
    other = checkout / "rust/target/tools"
    (other / ".fingerprint").mkdir(parents=True)
    _write(main, {"rust/b/lib.rs": "earlier"})
    source_ids.record(main, other)
    source_ids.date_sources(checkout, [checkout / PROFILE, other])
    assert "rust/a/lib.rs" in _dated(checkout) and "rust/b/lib.rs" not in _dated(checkout)
    # Nothing is known about what a state without a record was built from.
    (other / source_ids.RECORD).unlink()
    assert source_ids.date_sources(checkout, [checkout / PROFILE, other]) == 0
    assert not _dated(checkout)


def test_a_changed_file_is_newer_than_a_state_from_a_clock_that_runs_ahead(main: Path, checkout: Path) -> None:
    _write(checkout, {"rust/b/lib.rs": "new"})
    _saved_state(main, checkout)
    saved = checkout / PROFILE / source_ids.RECORD
    ahead = time.time() + 600
    saved.write_text(json.dumps({**json.loads(saved.read_text(encoding="utf-8")), "time": ahead}), encoding="utf-8")
    source_ids.date_sources(checkout, [checkout / PROFILE])
    assert (checkout / "rust/b/lib.rs").stat().st_mtime > ahead


def test_other_line_ending_rules_make_every_file_look_new(main: Path, checkout: Path) -> None:
    # A checkout then writes other bytes for the same content id.
    key = source_ids.key(checkout, ["rust/**"])
    _write(checkout, {".gitattributes": "*.rs text eol=lf\n"})
    _git(checkout, "add", "-A")
    assert source_ids.key(checkout, ["rust/**"]) != key
    _saved_state(main, checkout)
    assert source_ids.date_sources(checkout, [checkout / PROFILE]) == 0
    assert not _dated(checkout)


def test_files_count_by_their_exact_bytes_whatever_their_name(main: Path, checkout: Path) -> None:
    names = ("rust/a/lib.rs", 'rust/b/"quoted.rs') if os.name != "nt" else ("rust/a/lib.rs",)
    for root, ending in ((main, b"\n"), (checkout, b"\r\n")):
        _write(root, {".gitattributes": "*.rs text eol=lf\n"})
        for name in names:
            (root / name).write_bytes(b"x" + ending)
    assert source_ids.key(checkout, ["rust/**"]) != source_ids.key(main, ["rust/**"])
    _saved_state(main, checkout)
    source_ids.date_sources(checkout, [checkout / PROFILE])
    assert "rust/a/data" in _dated(checkout)
    changed = {*names, *(name.rpartition("/")[0] for name in names)}
    assert not changed & _dated(checkout)


@pytest.mark.skipif(os.name == "nt", reason="needs permission to make links on Windows")
@pytest.mark.parametrize("staged", [True, False])
@pytest.mark.parametrize("replaced", ["rust/a", "rust/a/lib.rs"])
def test_a_changed_link_makes_every_file_look_new(
    tmp_path: Path, main: Path, checkout: Path, replaced: str, staged: bool
) -> None:
    outside = tmp_path / "outside"
    shutil.copytree(checkout / "rust/a", outside)
    before = {path: path.stat().st_mtime_ns for path in (outside, *outside.rglob("*"))}
    for root in (main, checkout):
        (root / "rust/b/link").symlink_to(outside)
        (root / ".venv").mkdir()
        (root / ".venv/python").symlink_to(root)
    _saved_state(main, checkout)
    # The same link on both sides, and one inside installed packages, are fine.
    assert source_ids.date_sources(checkout, [checkout / PROFILE])
    assert {"rust/a", "rust/a/lib.rs", "rust/b"} <= _dated(checkout)

    if (checkout / replaced).is_dir():
        shutil.rmtree(checkout / replaced)
    else:
        (checkout / replaced).unlink()
    (checkout / replaced).symlink_to(outside / Path(replaced).relative_to("rust/a"))
    if staged:
        _git(checkout, "add", "-A")
    assert source_ids.source_ids(checkout)[replaced].startswith(source_ids.SYMLINK)
    assert source_ids.date_sources(checkout, [checkout / PROFILE]) == 0
    assert not _dated(checkout)
    assert {path: path.stat().st_mtime_ns for path in before} == before


def test_without_a_state_no_date_changes(checkout: Path) -> None:
    assert source_ids.date_sources(checkout, [checkout / PROFILE]) == 0
    assert not _dated(checkout)


def test_the_cache_key_follows_content_and_ignores_build_outputs(main: Path, checkout: Path) -> None:
    patterns = ["rust/**", "docs/x.md"]
    key = source_ids.key(checkout, patterns)
    assert key == source_ids.key(main, patterns)
    _write(checkout, {"rust/target/release/x": "x", "rust/a/__pycache__/x.pyc": "x", "docs/other.md": "x"})
    assert source_ids.key(checkout, patterns) == key
    for name in ("rust/a/lib.rs", "docs/x.md", "rust/a/generated.json", "rust/new.rs"):
        before = source_ids.key(checkout, patterns)
        _write(checkout, {name: "changed"})
        assert source_ids.key(checkout, patterns) != before


@pytest.mark.skipif(shutil.which("cargo") is None, reason="needs Cargo")
def test_cargo_rebuilds_exactly_the_crates_whose_files_changed(tmp_path: Path) -> None:
    package = '[package]\nname = "{0}"\nversion = "0.1.0"\nedition = "2021"\n'
    script = (
        'fn main() { println!("cargo:rerun-if-changed=data"); '
        'let n = std::fs::read_dir("data").unwrap().count(); println!("cargo:rustc-env=COUNT={n}"); }'
    )
    files = {
        ".gitignore": "target/\n",
        "rust/Cargo.toml": '[workspace]\nmembers = ["base", "data", "app"]\nresolver = "2"\n',
        "rust/base/Cargo.toml": package.format("base"),
        "rust/base/src/lib.rs": "pub const BASE: u8 = 1;\n",
        "rust/data/Cargo.toml": package.format("data"),
        "rust/data/build.rs": script,
        "rust/data/data/one": "1",
        "rust/data/src/lib.rs": 'pub const COUNT: &str = env!("COUNT");\n',
        "rust/app/Cargo.toml": package.format("app")
        + '[dependencies]\nbase = { path = "../base" }\ndata = { path = "../data" }\n',
        "rust/app/src/main.rs": 'fn main() { println!("{} {}", base::BASE, data::COUNT); }\n',
    }
    root = _checkout(tmp_path / "work", files)
    environment = {**os.environ, "CARGO_INCREMENTAL": "1", "CARGO_TARGET_DIR": str(root / "rust/target")}
    environment.pop("RUSTC_WRAPPER", None)

    def build() -> tuple[set[str], str]:
        command = ["cargo", "build", "--release", "--offline", "--manifest-path", "rust/Cargo.toml"]
        result = subprocess.run(command, cwd=root, env=environment, capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        compiled = {line.split()[1] for line in result.stderr.splitlines() if "Compiling" in line}
        printed = subprocess.run([str(root / PROFILE / "app")], check=True, capture_output=True, text=True).stdout
        return compiled, printed.strip()

    def pull_request(changes: dict[str, str]) -> tuple[set[str], str]:
        _write(root, changes)
        # A new checkout dates every file alike, here to before main's build.
        old = time.time() - 3600
        for name in source_ids.source_ids(root):
            os.utime(root / name, (old, old))
        source_ids.date_sources(root, [root / PROFILE])
        return build()

    assert build() == ({"base", "data", "app"}, "1 1")
    source_ids.record(root, root / PROFILE)
    assert pull_request({"notes.md": "x"}) == (set(), "1 1")
    assert pull_request({"rust/base/src/lib.rs": "pub const BASE: u8 = 7;\n"}) == ({"base", "app"}, "7 1")
    assert pull_request({"rust/data/data/two": "2"})[1] == "7 2"


def test_only_builds_that_date_their_files_keep_records(tmp_path: Path) -> None:
    def state(root: Path) -> Path:
        (root / "deps").mkdir(parents=True)
        for crate in ("guard_command", "hol_guard_runtime"):
            package = crate.replace("_", "-")
            for directory in (f"incremental/{crate}-1", f".fingerprint/{package}-1", f"build/{package}-1"):
                (root / directory).mkdir(parents=True)
            (root / "deps" / f"lib{crate}-1.rlib").write_bytes(b"x")
        return root

    dated, plain = state(tmp_path / "dated"), state(tmp_path / "plain")
    assert compiler_state.trim(dated, dated=True) == 3
    assert [path.name for path in (dated / "deps").iterdir()] == ["libguard_command-1.rlib"]
    assert [path.name for path in (dated / ".fingerprint").iterdir()] == ["guard-command-1"]
    assert compiler_state.trim(plain) == 6
    assert not any((plain / "deps").iterdir())
    # The other builds do not date their files, so Cargo has to rebuild it all.
    assert set(compiler_state.DATED) == {
        "evaluators",
        "runtime",
        "macos-runtime",
        "macos-runtime-build-tools",
    }
