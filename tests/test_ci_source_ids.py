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
from tests.support.links import symlink_or_skip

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


def _date(root: Path, profiles: list[Path]) -> int | None:
    if source_ids.dating_supported():
        return source_ids.date_sources(root, profiles)
    before = _dated(root)
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.date_sources(root, profiles)
    assert _dated(root) == before
    return None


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
    result = _date(checkout, [checkout / PROFILE])
    if result is not None:
        assert result == len(_dated(checkout))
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
    if _date(checkout, [checkout / PROFILE]) is None:
        return
    assert _dated(checkout) == {".gitignore", "rust/a/lib.rs", "rust/a/data/one.txt", "docs", "docs/x.md"}
    for name in ("rust", "rust/a", "rust/a/data", "rust/b", "rust/b/lib.rs", "rust/a/data/three.txt"):
        assert (checkout / name).stat().st_mtime > saved


def test_generated_files_count_by_their_content(main: Path, checkout: Path) -> None:
    _write(main, {"rust/a/generated.json": "same", "rust/b/generated.json": "main"})
    _write(checkout, {"rust/a/generated.json": "same", "rust/b/generated.json": "other"})
    _saved_state(main, checkout)
    if _date(checkout, [checkout / PROFILE]) is None:
        return
    assert "rust/a/generated.json" in _dated(checkout)
    assert not {"rust/b/generated.json", "rust/b"} & _dated(checkout)


def test_every_state_side_by_side_has_to_match(main: Path, checkout: Path) -> None:
    _saved_state(main, checkout)
    other = checkout / "rust/target/tools"
    (other / ".fingerprint").mkdir(parents=True)
    _write(main, {"rust/b/lib.rs": "earlier"})
    source_ids.record(main, other)
    if _date(checkout, [checkout / PROFILE, other]) is not None:
        assert "rust/a/lib.rs" in _dated(checkout) and "rust/b/lib.rs" not in _dated(checkout)
    # Nothing is known about what a state without a record was built from.
    (other / source_ids.RECORD).unlink()
    before = _dated(checkout)
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.date_sources(checkout, [checkout / PROFILE, other])
    assert _dated(checkout) == before


def test_a_changed_file_is_newer_than_a_state_from_a_clock_that_runs_ahead(main: Path, checkout: Path) -> None:
    _write(checkout, {"rust/b/lib.rs": "new"})
    _saved_state(main, checkout)
    saved = checkout / PROFILE / source_ids.RECORD
    ahead = time.time() + 600
    saved.write_text(json.dumps({**json.loads(saved.read_text(encoding="utf-8")), "time": ahead}), encoding="utf-8")
    if _date(checkout, [checkout / PROFILE]) is not None:
        assert (checkout / "rust/b/lib.rs").stat().st_mtime > ahead


def test_other_line_ending_rules_make_every_file_look_new(main: Path, checkout: Path) -> None:
    # A checkout then writes other bytes for the same content id.
    key = source_ids.key(checkout, ["rust/**"])
    _write(checkout, {".gitattributes": "*.rs text eol=lf\n"})
    _git(checkout, "add", "-A")
    assert source_ids.key(checkout, ["rust/**"]) != key
    _saved_state(main, checkout)
    assert _date(checkout, [checkout / PROFILE]) in {None, 0}
    assert not _dated(checkout)


def test_files_count_by_their_exact_bytes_whatever_their_name(main: Path, checkout: Path) -> None:
    names = ("rust/a/lib.rs", 'rust/b/"quoted.rs') if os.name != "nt" else ("rust/a/lib.rs",)
    for root, ending in ((main, b"\n"), (checkout, b"\r\n")):
        _write(root, {".gitattributes": "*.rs text eol=lf\n"})
        for name in names:
            (root / name).write_bytes(b"x" + ending)
    assert source_ids.key(checkout, ["rust/**"]) != source_ids.key(main, ["rust/**"])
    _saved_state(main, checkout)
    if _date(checkout, [checkout / PROFILE]) is None:
        return
    assert "rust/a/data" in _dated(checkout)
    changed = {*names, *(name.rpartition("/")[0] for name in names)}
    assert not changed & _dated(checkout)


def test_git_clean_normalized_bytes_still_change_exact_identity(main: Path, checkout: Path) -> None:
    name = "rust/a/lib.rs"
    for root in (main, checkout):
        _write(root, {".gitattributes": "*.rs text eol=lf\n"})
        (root / name).write_bytes(b"x\n")
        _git(root, "add", "-A")
    (checkout / name).write_bytes(b"x\r\n")
    # Both index blobs are the same, and Git applies normalization to its
    # working-tree comparison. The native build reads physical bytes.
    for root in (main, checkout):
        _git(root, "diff", "--quiet", "--", name)
    assert source_ids.file_ids(main)[name] != source_ids.file_ids(checkout)[name]
    assert source_ids.key(main, ["rust/**"]) != source_ids.key(checkout, ["rust/**"])
    _saved_state(main, checkout)
    if _date(checkout, [checkout / PROFILE]) is None:
        return
    assert name not in _dated(checkout)
    assert "rust/a/data" in _dated(checkout)


@pytest.mark.skipif(os.name == "nt", reason="needs permission to make links on Windows")
@pytest.mark.parametrize("staged", [True, False])
@pytest.mark.parametrize("replaced", ["rust/a", "rust/a/lib.rs"])
def test_changed_link_refuses_state_without_dating_outside(
    tmp_path: Path, main: Path, checkout: Path, replaced: str, staged: bool
) -> None:
    outside = tmp_path / "outside"
    shutil.copytree(checkout / "rust/a", outside)
    before = {path: path.stat().st_mtime_ns for path in (outside, *outside.rglob("*"))}
    _saved_state(main, checkout)
    if (checkout / replaced).is_dir():
        shutil.rmtree(checkout / replaced)
    else:
        (checkout / replaced).unlink()
    symlink_or_skip(checkout / replaced, outside / Path(replaced).relative_to("rust/a"))
    if staged:
        _git(checkout, "add", "-A")
    key = source_ids.key(checkout, ["rust/**"])
    assert source_ids.key(checkout, ["rust/**"]) != key
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.date_sources(checkout, [checkout / PROFILE])
    assert not _dated(checkout)
    assert {path: path.stat().st_mtime_ns for path in before} == before


@pytest.mark.skipif(os.name == "nt", reason="needs permission to make links on Windows")
def test_unchanged_external_link_is_never_a_reusable_record(tmp_path: Path, main: Path, checkout: Path) -> None:
    outside = tmp_path / "outside"
    outside.write_bytes(b"old")
    for root in (main, checkout):
        symlink_or_skip(root / "rust/b/link", outside)
        _git(root, "add", "-A")
    _saved_state(main, checkout)
    saved = checkout / PROFILE / source_ids.RECORD
    assert json.loads(saved.read_text(encoding="utf-8"))["reusable"] is False
    outside.write_bytes(b"new")
    before = outside.stat().st_mtime_ns
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.date_sources(checkout, [checkout / PROFILE])
    assert not _dated(checkout)
    assert outside.stat().st_mtime_ns == before
    key = source_ids.key(checkout, ["rust/**"])
    assert source_ids.key(checkout, ["rust/**"]) != key


def test_empty_generated_directory_changes_parent_identity(main: Path, checkout: Path) -> None:
    key = source_ids.key(checkout, ["rust/**"])
    _saved_state(main, checkout)
    (checkout / "rust/a/data/empty").mkdir()
    assert source_ids.key(checkout, ["rust/**"]) != key
    if _date(checkout, [checkout / PROFILE]) is None:
        return
    assert not {"rust/a", "rust/a/data", "rust/a/data/empty"} & _dated(checkout)
    assert "rust/a/lib.rs" in _dated(checkout)


def test_build_record_requires_equal_before_after_sources(checkout: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Python 3.10 has no file_digest; the same bounded descriptor read must work.
    monkeypatch.delattr(source_ids.hashlib, "file_digest", raising=False)
    content = b"synthetic source" * 50_000
    (checkout / "rust/a/lib.rs").write_bytes(content)
    profile = checkout / PROFILE
    profile.mkdir(parents=True)
    before = source_ids.capture(checkout)
    assert before is not None
    assert before["rust/a/lib.rs"].endswith(source_ids.hashlib.sha256(content).hexdigest())
    source_ids.record_verified(checkout, profile, before)
    assert source_ids.read_record(profile / source_ids.RECORD)["ids"] == before
    (checkout / "rust/a/lib.rs").write_text("new", encoding="utf-8")
    source_ids.record_verified(checkout, profile, before)
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.read_record(profile / source_ids.RECORD)


@pytest.mark.parametrize(
    "malformed",
    [
        '{"version":2,"time":1,"reusable":true,"ids":{},"ids":{}}',
        '{"version":2,"time":NaN,"reusable":true,"ids":{"x":"dir ' + "a" * 64 + '"}}',
        '{"version":1,"time":1,"reusable":true,"ids":{"x":"dir ' + "a" * 64 + '"}}',
        '{"version":2,"time":1,"reusable":true,"ids":{"../x":"dir ' + "a" * 64 + '"}}',
    ],
)
def test_unknown_or_malformed_source_record_cannot_backdate(checkout: Path, malformed: str) -> None:
    profile = checkout / PROFILE
    profile.mkdir(parents=True)
    (profile / source_ids.RECORD).write_text(malformed, encoding="utf-8")
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.date_sources(checkout, [profile])
    assert not _dated(checkout)


def test_unavailable_descriptor_timestamp_does_not_modify_sources(
    main: Path, checkout: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _saved_state(main, checkout)
    before = (checkout / "rust/a/lib.rs").stat().st_mtime_ns
    monkeypatch.setattr(source_ids, "dating_supported", lambda: False)
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.date_sources(checkout, [checkout / PROFILE])
    assert (checkout / "rust/a/lib.rs").stat().st_mtime_ns == before
    assert source_ids.key(main, ["rust/**"]) == source_ids.key(checkout, ["rust/**"])


def test_expected_snapshot_mismatch_refuses_before_any_date(main: Path, checkout: Path) -> None:
    _saved_state(main, checkout)
    before = source_ids.capture(checkout)
    assert before is not None
    path = checkout / "rust/a/lib.rs"
    path.write_bytes(b"different")
    date = path.stat().st_mtime_ns
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.date_sources(checkout, [checkout / PROFILE], expected=before)
    assert path.stat().st_mtime_ns == date
    assert not _dated(checkout)


@pytest.mark.skipif(not source_ids.dating_supported(), reason="requires descriptor-bound source dating")
def test_replaced_ancestor_cannot_receive_timestamp(tmp_path: Path, checkout: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    external = outside / "lib.rs"
    external.write_bytes(b"outside")
    observed = external.stat().st_mtime_ns
    name = "rust/a/lib.rs"
    old = source_ids._observe_path(checkout.resolve(), name)
    (checkout / "rust/a").rename(checkout / "rust/original")
    symlink_or_skip(checkout / "rust/a", outside)
    with pytest.raises((OSError, source_ids.SourceIdentityError)):
        source_ids._touch_source(checkout.resolve(), name, old, source_ids.UNCHANGED)
    assert external.stat().st_mtime_ns == observed


@pytest.mark.skipif(not source_ids.dating_supported(), reason="requires descriptor-bound source dating")
def test_replaced_regular_ancestor_cannot_receive_timestamp(checkout: Path) -> None:
    name = "rust/a/lib.rs"
    old = source_ids._observe_path(checkout.resolve(), name)
    parent = checkout / "rust/a"
    moved = checkout / "rust/old-a"
    parent.rename(moved)
    parent.mkdir()
    # Keep the very same file inode but substitute its parent directory.
    (moved / "lib.rs").rename(parent / "lib.rs")
    before = (parent / "lib.rs").stat().st_mtime_ns
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids._touch_source(checkout.resolve(), name, old, source_ids.UNCHANGED)
    assert (parent / "lib.rs").stat().st_mtime_ns == before


def test_exact_cache_snapshot_rechecks_same_scope_and_original_digest(tmp_path: Path, checkout: Path) -> None:
    snapshot = tmp_path / "cache-scope.json"
    digest, reusable = source_ids.write_snapshot(checkout, snapshot, ["rust/**"])
    assert reusable
    source_ids.verify_snapshot(checkout, snapshot, digest)
    (checkout / "rust/a/lib.rs").write_bytes(b"different")
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.verify_snapshot(checkout, snapshot, digest)
    # Rewriting the snapshot to the newer source does not change the original key.
    newer, reusable = source_ids.write_snapshot(checkout, snapshot, ["rust/**"])
    assert reusable and newer != digest
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.verify_snapshot(checkout, snapshot, digest)


def test_exact_cache_scope_binds_even_initially_empty_patterns(tmp_path: Path, checkout: Path) -> None:
    broad = ["rust/**", "not-present/**"]
    narrow = ["rust/**"]
    snapshot = tmp_path / "cache-scope.json"
    original, reusable = source_ids.write_snapshot(checkout, snapshot, broad)
    assert reusable
    # Both scopes initially contain precisely the same files. The scope itself
    # must be part of the digest, not just the inventory.
    assert source_ids.file_ids(checkout, ["rust", "not-present"]) == source_ids.file_ids(checkout, ["rust"])
    assert source_ids.exact_identity(checkout, narrow) != (original, True)
    _write(checkout, {"not-present/new.rs": "new"})
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.verify_snapshot(checkout, snapshot, original)
    forged = json.loads(snapshot.read_text(encoding="utf-8"))
    forged["patterns"] = narrow
    snapshot.write_text(json.dumps(forged), encoding="utf-8")
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.verify_snapshot(checkout, snapshot, original)


@pytest.mark.skipif(os.name == "nt", reason="needs permission to make links on Windows")
def test_uncertain_cache_snapshot_never_admits_random_key(tmp_path: Path, checkout: Path) -> None:
    symlink_or_skip(checkout / "rust/link", checkout / "rust/a/lib.rs")
    snapshot = tmp_path / "cache-scope.json"
    digest, reusable = source_ids.write_snapshot(checkout, snapshot, ["rust/**"])
    assert not reusable
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.verify_snapshot(checkout, snapshot, digest)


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
@pytest.mark.skipif(not source_ids.dating_supported(), reason="requires descriptor-bound source dating")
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
        "clippy",
        "evaluators",
        "runtime",
        "macos-runtime",
        "macos-runtime-build-tools",
    }


@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        (source_ids.SourceIdentityError("source open identity changed"), "source open identity changed"),
        (OSError(13, "private error details", "private/source/path"), "filesystem error: EACCES"),
    ],
)
def test_initial_snapshot_refusal_logs_only_bounded_reason(
    checkout: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys, failure: Exception, reason: str
) -> None:
    snapshot = tmp_path / "snapshot.json"

    def refuse(*args, **kwargs):
        raise failure

    monkeypatch.chdir(checkout)
    monkeypatch.setattr(source_ids, "file_ids", refuse)
    assert source_ids.main(["--snapshot", str(snapshot), "rust/**"]) == 0
    identified = capsys.readouterr()
    assert "sources-reusable=false" in identified.out
    assert reason in identified.err
    assert "private error details" not in identified.err and "private/source/path" not in identified.err
    digest = json.loads(snapshot.read_text())["digest"]
    assert source_ids.main(["--verify-snapshot", str(snapshot), "--expected-digest", digest]) == 1
    verified = capsys.readouterr()
    assert "initial snapshot not reusable" in verified.err
    assert "Native cache source identity could not be verified." in verified.err
