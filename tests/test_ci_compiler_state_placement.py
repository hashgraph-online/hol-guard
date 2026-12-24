"""A compiler cache cannot alter a live profile until complete and validated."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from scripts.ci import compiler_state as cs
from scripts.ci import compiler_state_tar as state_tar
from scripts.ci import source_ids


def _record(value: str = "new", *, reusable: bool = True) -> bytes:
    ids = {"rust/lib.rs": "file 420 " + ("a" if value == "new" else "b") * 64}
    return json.dumps(
        {"version": 2, "time": 1_700_000_000, "ids": ids if reusable else {}, "reusable": reusable}
    ).encode()


def _archive(extra: tuple[tuple[str, bytes, bytes], ...] = (), *, record: bytes | None = None) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name in cs.STATE_DIRECTORIES:
            member = tarfile.TarInfo(name)
            member.type = tarfile.DIRTYPE
            member.mode = 0o755
            archive.addfile(member)
        record = _record() if record is None else record
        for name, kind, content in (
            ("deps/libshared.rlib", tarfile.REGTYPE, b"new"),
            (source_ids.RECORD, tarfile.REGTYPE, record),
            *extra,
        ):
            member = tarfile.TarInfo(name)
            member.type = kind
            member.mode = 0o755
            member.size = len(content)
            member.linkname = "../escape"
            member.pax_headers = {"mtime": "1234.123456789"}
            archive.addfile(member, io.BytesIO(content) if kind == tarfile.REGTYPE else None)
    return output.getvalue()


def _profile(root: Path) -> Path:
    profile = root / "release"
    for name in cs.STATE_DIRECTORIES:
        (profile / name).mkdir(parents=True)
        (profile / name / "old").write_bytes(name.encode())
    (profile / "deps/libshared.rlib").write_bytes(b"old")
    (profile / "deps/other.rlib").write_bytes(b"stale")
    (profile / source_ids.RECORD).write_bytes(_record("old"))
    (profile / "unrelated").write_bytes(b"kept")
    return profile


@pytest.mark.parametrize("prior_state", ["none", "record", "incremental", "complete"])
def test_preplacement_failure_keeps_only_the_dependency_cache(
    prior_state: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cs, "ROOT", tmp_path)
    profile = tmp_path / "rust/target/release"
    for name in (".fingerprint", "build", "deps"):
        (profile / name).mkdir(parents=True)
        (profile / name / "old").write_bytes(name.encode())
    if prior_state in {"record", "complete"}:
        (profile / source_ids.RECORD).write_bytes(_record("old"))
    if prior_state in {"incremental", "complete"}:
        (profile / "incremental").mkdir()
    assert cs.main(["dependency-fallback", "--directory", str(profile)]) == 0
    for name in (".fingerprint", "build", "deps"):
        if prior_state == "none":
            assert (profile / name / "old").read_bytes() == name.encode()
        else:
            assert not (profile / name).exists()
    assert not (profile / "incremental").exists()
    assert not (profile / source_ids.RECORD).exists()


def test_dependency_fallback_refuses_a_linked_state_entry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cs, "ROOT", tmp_path)
    profile = tmp_path / "rust/target/release"
    profile.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "kept").write_bytes(b"unchanged")
    try:
        (profile / "deps").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are unavailable on this runner")
    assert cs.main(["dependency-fallback", "--directory", str(profile)]) == 2
    assert (outside / "kept").read_bytes() == b"unchanged"


def test_archive_from_posix_tar_preserves_directory_members(tmp_path: Path) -> None:
    tar = shutil.which("tar")
    if tar is None:
        pytest.skip("CI packing requires tar")
    profile = _profile(tmp_path)
    packed = subprocess.run(
        [tar, "--format=posix", "-cf", "-", "-C", str(profile), *cs.STATE_ENTRIES],
        check=True,
        capture_output=True,
    ).stdout
    unpacked = tmp_path / "stage"
    cs.extract(io.BytesIO(packed), unpacked)
    assert (unpacked / "deps/libshared.rlib").read_bytes() == b"old"
    assert (unpacked / source_ids.RECORD).read_bytes() == _record("old")


def test_valid_state_keeps_the_file_and_cargo_mtime(tmp_path: Path) -> None:
    unpacked = tmp_path / "stage"
    cs.extract(io.BytesIO(_archive()), unpacked)
    shared = unpacked / "deps/libshared.rlib"
    assert shared.read_bytes() == b"new"
    # Windows may round subsecond filesystem timestamps to 100 ns.
    assert abs(shared.stat().st_mtime_ns - 1234123456789) < 1000
    profile = _profile(tmp_path)
    cs.place(unpacked, profile)
    assert (profile / "deps/libshared.rlib").read_bytes() == b"new"
    assert not (profile / "deps/other.rlib").exists()
    assert (profile / "unrelated").read_bytes() == b"kept"
    assert (profile / source_ids.RECORD).read_bytes() == _record()


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("../outside", tarfile.REGTYPE),
        ("/absolute", tarfile.REGTYPE),
        ("deps/link", tarfile.SYMTYPE),
        ("deps/hard", tarfile.LNKTYPE),
        ("deps/NUL.txt", tarfile.REGTYPE),
        ("deps/a:b", tarfile.REGTYPE),
        ("deps/LIBSHARED.rlib", tarfile.REGTYPE),
        ("deps/libshared.rlib", tarfile.REGTYPE),
        ("other", tarfile.DIRTYPE),
        ("deps/parent/missing", tarfile.REGTYPE),
        ("deps/pipe", tarfile.FIFOTYPE),
    ],
)
def test_unsupported_member_is_refused(name: str, kind: bytes, tmp_path: Path) -> None:
    with pytest.raises((ValueError, tarfile.TarError)):
        cs.extract(io.BytesIO(_archive(((name, kind, b""),))), tmp_path / "stage")
    assert not (tmp_path / "outside").exists()


def test_nonzero_trailer_and_incomplete_end_are_refused(tmp_path: Path) -> None:
    data = _archive()
    with pytest.raises(ValueError, match="after compiler-state archive"):
        cs.extract(io.BytesIO(data + b"unexpected"), tmp_path / "extra")
    # Cut immediately after the first zero header, leaving no second marker.
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        archive.getmembers()
        end = archive.offset + tarfile.BLOCKSIZE
    with pytest.raises(ValueError, match="end marker"):
        cs.extract(io.BytesIO(data[:end]), tmp_path / "short")


def test_incomplete_stage_never_touches_the_profile(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    incomplete = tmp_path / "stage"
    (incomplete / ".fingerprint").mkdir(parents=True)
    with pytest.raises(ValueError, match="incomplete"):
        cs.place(incomplete, profile)
    assert (profile / "deps/libshared.rlib").read_bytes() == b"old"
    assert (profile / ".fingerprint/old").exists()


@pytest.mark.parametrize("move_number", range(1, 11))
def test_each_failed_rename_restores_the_complete_old_generation(
    move_number: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile = _profile(tmp_path)
    unpacked = tmp_path / "stage"
    cs.extract(io.BytesIO(_archive()), unpacked)
    replace = Path.replace
    moved = 0

    def fail(self: Path, target: Path) -> Path:
        nonlocal moved
        if self.parent in (unpacked, profile):
            moved += 1
            if moved == move_number:
                raise OSError("synthetic placement failure")
        return replace(self, target)

    monkeypatch.setattr(Path, "replace", fail)
    with pytest.raises(OSError, match="synthetic placement"):
        cs.place(unpacked, profile)
    for name in cs.STATE_DIRECTORIES:
        assert (profile / name / "old").read_bytes() == name.encode()
    assert (profile / "deps/libshared.rlib").read_bytes() == b"old"
    assert (profile / "deps/other.rlib").read_bytes() == b"stale"
    assert (profile / source_ids.RECORD).read_bytes() == _record("old")
    assert (profile / "unrelated").read_bytes() == b"kept"
    assert not list(tmp_path.glob("compiler-state-backup-*"))


def test_after_effect_failure_rolls_back_and_rollback_failure_is_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile = _profile(tmp_path)
    unpacked = tmp_path / "stage"
    cs.extract(io.BytesIO(_archive()), unpacked)
    replace = Path.replace

    def fail(self: Path, target: Path) -> Path:
        if self == unpacked / source_ids.RECORD:
            replace(self, target)
            raise OSError("after effect")
        return replace(self, target)

    monkeypatch.setattr(Path, "replace", fail)
    with pytest.raises(OSError, match="after effect"):
        cs.place(unpacked, profile)
    assert (profile / source_ids.RECORD).read_bytes() == _record("old")
    assert (profile / "deps/other.rlib").read_bytes() == b"stale"

    def fail_rollback(self: Path, target: Path) -> Path:
        if self == unpacked / source_ids.RECORD or self.parent.name.startswith("compiler-state-backup-"):
            raise OSError("rollback failure")
        return replace(self, target)

    monkeypatch.setattr(Path, "replace", fail_rollback)
    with pytest.raises(cs.PlacementIncompleteError, match="rollback failed"):
        cs.place(unpacked, profile)
    backups = list(tmp_path.glob("compiler-state-backup-*/source-ids.json"))
    assert len(backups) == 1 and backups[0].read_bytes() == _record("old")


@pytest.mark.parametrize("record", [b"not JSON", b'{"time":1,"ids":{}}', _record(reusable=False)])
def test_bad_record_never_reaches_live_state(record: bytes, tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    unpacked = tmp_path / "stage"
    cs.extract(io.BytesIO(_archive(record=record)), unpacked)
    with pytest.raises(ValueError):
        cs.place(unpacked, profile)
    assert (profile / source_ids.RECORD).read_bytes() == _record("old")
    assert (profile / "deps/libshared.rlib").read_bytes() == b"old"


def test_cold_cleanup_removes_the_complete_generation_and_refuses_linked_state(tmp_path: Path) -> None:
    checkout = tmp_path / "checkout"
    profile = _profile(checkout / "rust/target")
    cs.remove_state(profile)
    assert not any((profile / name).exists() for name in cs.STATE_ENTRIES)
    assert (profile / "unrelated").read_bytes() == b"kept"
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "kept").write_bytes(b"outside")
    try:
        (profile / "deps").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(cs.PlacementIncompleteError):
        cs.remove_state(profile)
    assert (outside / "kept").read_bytes() == b"outside"


def _linked_archive(target: str, *, name: str = "deps/alias", first: bool = False) -> bytes:
    # Preserve full directory and timestamp metadata and insert a link with
    # a caller-selected target.
    output = io.BytesIO()
    with (
        tarfile.open(fileobj=io.BytesIO(_archive()), mode="r:") as old,
        tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive,
    ):
        member = tarfile.TarInfo(name)
        member.type = tarfile.LNKTYPE
        member.linkname = target
        member.mode = 0o755
        member.pax_headers = {"mtime": "1234.123456789"}
        for original in old:
            if first and original.name == "deps/libshared.rlib":
                archive.addfile(member)
            archive.addfile(original, old.extractfile(original) if original.isreg() else None)
        if not first:
            archive.addfile(member)
    return output.getvalue()


def test_same_tree_prior_regular_hardlink_preserves_identity(tmp_path: Path) -> None:
    unpacked = tmp_path / "stage"
    cs.extract(io.BytesIO(_linked_archive("deps/libshared.rlib")), unpacked)
    first, alias = unpacked / "deps/libshared.rlib", unpacked / "deps/alias"
    assert first.samefile(alias)
    profile = _profile(tmp_path)
    cs.place(unpacked, profile)
    assert (profile / "deps/libshared.rlib").samefile(profile / "deps/alias")


@pytest.mark.parametrize(
    ("target", "name", "first"),
    [
        ("deps/libshared.rlib", "build/alias", False),
        ("../deps/libshared.rlib", "deps/alias", False),
        ("deps/libshared.rlib", "deps/alias", True),
        ("deps/missing", "deps/alias", False),
        ("deps/alias", "deps/alias", False),
        ("/deps/libshared.rlib", "deps/alias", False),
    ],
)
def test_hardlink_to_any_other_target_is_refused(target: str, name: str, first: bool, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="hardlink"):
        cs.extract(io.BytesIO(_linked_archive(target, name=name, first=first)), tmp_path / "stage")


@pytest.mark.parametrize(
    ("limit", "value"),
    [
        ("MAX_STATE_MEMBERS", 2),
        ("MAX_STATE_BYTES", 1),
        ("MAX_STATE_DEPTH", 1),
        ("MAX_EXPANDED_BYTES", 512),
        ("MAX_TAR_PADDING", 512),
    ],
)
def test_archive_resource_bounds(limit: str, value: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(state_tar, limit, value)
    with pytest.raises(ValueError, match="limit"):
        cs.extract(io.BytesIO(_archive()), tmp_path / "stage")


def test_stage_is_inside_checked_target_and_rejects_linked_ancestor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    monkeypatch.setattr(cs, "ROOT", checkout)
    profile = checkout / "rust/target/release"
    safe = cs.prepare_stage(profile)
    assert safe.parent == profile.parent and safe.name.startswith("compiler-state-stage-")
    with pytest.raises(ValueError, match="outside"):
        cs.prepare_stage(checkout / "rust/target/../other")
    with pytest.raises(ValueError, match="outside"):
        cs.prepare_stage(tmp_path / "outside")
    safe.rmdir()
    (checkout / "rust/target").rmdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (checkout / "rust/target").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are unavailable on this runner")
    with pytest.raises(ValueError, match="ancestor"):
        cs.prepare_stage(profile)
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize("reverse", [False, True])
def test_existing_destination_case_aliases_are_refused(
    reverse: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile = _profile(tmp_path)
    dep = profile
    (dep / "Source-Ids.json").touch()
    if len([name for name in dep.iterdir() if name.name.casefold() == "source-ids.json"]) != 2:
        pytest.skip("filesystem cannot represent both case aliases")
    unpacked = tmp_path / "stage"
    cs.extract(io.BytesIO(_archive()), unpacked)
    iterdir = Path.iterdir

    def ordered(path: Path):
        values = list(iterdir(path))
        return iter(sorted(values, reverse=reverse)) if path == dep else iter(values)

    monkeypatch.setattr(Path, "iterdir", ordered)
    with pytest.raises(ValueError, match="ambiguous compiler-state destination"):
        cs.place(unpacked, profile)
    assert (profile / "deps/libshared.rlib").read_bytes() == b"old"
    assert (profile / ".fingerprint/old").exists()


@pytest.mark.parametrize("kind", [tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK])
def test_metadata_header_size_is_refused_before_body_read(kind: bytes, tmp_path: Path) -> None:
    member = tarfile.TarInfo("extension")
    member.type = kind
    member.size = state_tar.MAX_METADATA_HEADER_BYTES + 1
    source = io.BytesIO(member.tobuf(format=tarfile.GNU_FORMAT) + b"\0" * 1024**2)
    with pytest.raises(tarfile.ReadError, match="extension header exceeds"):
        cs.extract(source, tmp_path / "stage")
    # tarfile may buffer the first record, but must not read the claimed body.
    assert source.tell() <= tarfile.RECORDSIZE


def _pax_header(kind: bytes = tarfile.XHDTYPE) -> bytes:
    data = b"11 mtime=1\n"
    member = tarfile.TarInfo("extension")
    member.type = kind
    member.size = len(data)
    return member.tobuf(format=tarfile.GNU_FORMAT) + data + b"\0" * (512 - len(data))


@pytest.mark.parametrize(
    ("limit", "value", "kind"),
    [
        ("MAX_METADATA_DEPTH", 2, tarfile.XHDTYPE),
        ("MAX_METADATA_COUNT", 2, tarfile.XHDTYPE),
        ("MAX_METADATA_BYTES", 20, tarfile.XHDTYPE),
    ],
)
def test_nested_metadata_limits_before_visible_member(
    limit: str, value: int, kind: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(state_tar, limit, value)
    data = _pax_header(kind) * 4 + _archive()
    with pytest.raises(tarfile.ReadError, match="extension header exceeds"):
        cs.extract(io.BytesIO(data), tmp_path / "stage")


def test_sparse_pax_member_is_refused_before_expansion(tmp_path: Path) -> None:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
        member = tarfile.TarInfo("deps/sparse")
        member.pax_headers = {"GNU.sparse.major": "1", "GNU.sparse.minor": "0"}
        archive.addfile(member)
    with pytest.raises(tarfile.ReadError, match="sparse compiler-state member"):
        cs.extract(io.BytesIO(output.getvalue()), tmp_path / "stage")


def test_global_pax_map_is_refused_before_reading_its_body(tmp_path: Path) -> None:
    output = io.BytesIO()
    # A modest global header with many tiny distinct keys used to be copied
    # into every subsequent TarInfo. No global header is accepted, even small.
    global_fields = {f"key{index}": "x" for index in range(2048)}
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT, pax_headers=global_fields) as archive:
        for index in range(100):
            archive.addfile(tarfile.TarInfo(f"deps/item{index}"))
    source = io.BytesIO(output.getvalue())
    with pytest.raises(tarfile.ReadError, match="global PAX"):
        cs.extract(source, tmp_path / "stage")
    assert source.tell() <= tarfile.RECORDSIZE
    assert not list((tmp_path / "stage").iterdir())


def test_completed_per_entry_metadata_is_not_retained(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name in cs.STATE_DIRECTORIES:
            member = tarfile.TarInfo(name)
            member.type = tarfile.DIRTYPE
            member.mode = 0o755
            archive.addfile(member)
        for index in range(100):
            member = tarfile.TarInfo(f"deps/item{index}")
            member.pax_headers = {f"key{key}": "x" for key in range(128)}
            archive.addfile(member)
        record = _record()
        member = tarfile.TarInfo(source_ids.RECORD)
        member.size = len(record)
        archive.addfile(member, io.BytesIO(record))
    original_next = tarfile.TarFile.next
    peak = 0

    def observed(archive: tarfile.TarFile) -> tarfile.TarInfo | None:
        nonlocal peak
        result = original_next(archive)
        peak = max(peak, len(archive.members))
        return result

    monkeypatch.setattr(tarfile.TarFile, "next", observed)
    unpacked = tmp_path / "stage"
    cs.extract(io.BytesIO(output.getvalue()), unpacked)
    assert peak <= 1
    assert len(list((unpacked / "deps").iterdir())) == 100
