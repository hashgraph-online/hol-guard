"""Private qualification roots, driver-owned mode tightening and numbered work dirs. No live inference."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ci.gauntlet import fixtures, qualify, qualify_roots
from tests.test_guard_gauntlet_qualify import _args, _fake_setup, _summary


def test_private_dir_requires_an_owned_mode_700_directory(tmp_path: Path) -> None:
    path = tmp_path / "private"
    assert qualify_roots.private_dir(path) == path
    assert (path.stat().st_mode & 0o777) == 0o700
    link = tmp_path / "link"
    link.symlink_to(path, target_is_directory=True)
    with pytest.raises(RuntimeError, match="real directory"):
        qualify_roots.private_dir(link)
    not_dir = tmp_path / "file"
    not_dir.write_text("x")
    with pytest.raises(RuntimeError, match="real directory"):
        qualify_roots.private_dir(not_dir)


def test_private_dir_rejects_a_shared_directory_it_does_not_own(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o770)
    before = shared.stat().st_mode & 0o777
    assert before & 0o077
    with pytest.raises(RuntimeError, match="not private"):
        qualify_roots.private_dir(shared)
    # The directory is never modified, only verified.
    assert (shared.stat().st_mode & 0o777) == before


def test_private_dir_tightens_only_inside_the_driver_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o770)
    assert shared.stat().st_mode & 0o077
    with pytest.raises(RuntimeError, match="not private"):
        qualify_roots.private_dir(shared, tighten=False)
    # Explicit tighten (granted by the caller for driver-owned roots) fixes the mode.
    assert qualify_roots.private_dir(shared, tighten=True) == shared
    assert (shared.stat().st_mode & 0o777) == 0o700
    # driver_owned marks paths inside the monkeypatched default roots.
    monkeypatch.setattr(qualify_roots, "default_tmp_root", lambda: tmp_path / "tmp-root")
    assert qualify_roots.driver_owned(tmp_path / "tmp-root" / "w" / "1")
    assert not qualify_roots.driver_owned(tmp_path / "elsewhere")
    nested = tmp_path / "tmp-root" / "nested"
    monkeypatch.setattr(qualify_roots, "DEFAULT_CACHE_ROOT", tmp_path / "cache-root")
    assert qualify_roots.driver_owned(nested)
    nested.mkdir(mode=0o755, parents=True)
    tighten = qualify_roots.driver_owned(nested)
    assert qualify_roots.private_dir(nested, tighten=tighten) == nested
    assert (nested.stat().st_mode & 0o777) == 0o700


def test_mkdir_private_creates_every_missing_component_mode_700(tmp_path: Path) -> None:
    deep = tmp_path / "a" / "b" / "c"
    fixtures.mkdir_private(deep)
    for level in (tmp_path / "a", tmp_path / "a" / "b", deep):
        assert (level.stat().st_mode & 0o777) == 0o700


def test_work_roots_continue_past_999(tmp_path: Path) -> None:
    (tmp_path / "w").mkdir(mode=0o700)
    for name in ("997", "999", "note"):
        (tmp_path / "w" / name).mkdir(mode=0o700)
    assert qualify.attempt_work_root(tmp_path / "w").name == "1000"
    assert qualify.attempt_work_root(tmp_path / "w").name == "1001"


def test_driver_resolves_relative_roots_before_setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    _fake_setup(monkeypatch, tmp_path, [_summary([{"id": "a", "outcome": "pass"}], True)])
    args = _args(
        tmp_path,
        run_root=Path("rel-run"),
        cache_root=Path("rel-cache"),
        work_parent=Path("rel-w"),
        sdk_root=Path("sdk"),
    )
    assert qualify.main(args) == 0
    assert args.run_root.is_absolute() and args.work_parent.is_absolute()
    result = json.loads((tmp_path / "rel-run" / "qualification.json").read_text())
    assert result["run_root"] == str((tmp_path / "rel-run").resolve())
    assert result["sdk"]["root"] == str((tmp_path / "sdk").resolve())
    assert result["attempts"][0]["work_root"] == str((tmp_path / "rel-w" / "1").resolve())


def test_case_homes_default_to_a_folder_a_real_home_could_be(monkeypatch: pytest.MonkeyPatch) -> None:
    # Guard only treats ~/.local/bin as an execution root when no folder above
    # it is writable by other users, and it reviews reads below a hidden folder
    # that it allows in an ordinary project. Real homes never sit under the
    # sticky, world-writable /tmp and real projects do not live in ~/.cache, so
    # neither may the fixtures that stand in for them. The roots are pinned so
    # the check does not depend on the runner's HOME.
    home = Path("/home/gauntlet-operator")
    cache_root = home / ".cache" / "hol-guard-gauntlet"
    monkeypatch.setattr(qualify_roots, "DEFAULT_CACHE_ROOT", cache_root)
    monkeypatch.setattr(qualify_roots, "DEFAULT_WORK_PARENT", home / "gw")
    work_parent = qualify_roots.default_work_parent(cache_root)
    assert work_parent == home / "gw"
    assert qualify_roots.hidden_component(work_parent) is None
    assert not work_parent.is_relative_to(qualify_roots.default_tmp_root())
    assert not work_parent.is_relative_to(Path("/tmp"))
    assert not qualify_roots.driver_owned(work_parent)


def test_default_work_parent_resolves_symlinked_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "real-home"
    home.mkdir()
    alias = tmp_path / "home-link"
    alias.symlink_to(home, target_is_directory=True)
    cache_root = alias / ".cache" / "hol-guard-gauntlet"
    work_parent = alias / "gw"
    monkeypatch.setattr(qualify_roots, "DEFAULT_CACHE_ROOT", cache_root)
    monkeypatch.setattr(qualify_roots, "DEFAULT_WORK_PARENT", work_parent)
    # main resolves the cache path before asking for a default work parent.
    assert qualify_roots.default_work_parent(cache_root.resolve()) == work_parent
    assert qualify_roots.hidden_component(work_parent.resolve()) is None


def test_case_homes_follow_an_explicit_cache_root(tmp_path: Path) -> None:
    # A host whose home cache is read-only still runs with --cache-root alone.
    assert qualify_roots.default_work_parent(tmp_path / "cache") == tmp_path / "cache" / "w"


def test_a_hidden_work_parent_is_refused_before_any_setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Fixtures below ~/.cache turned ordinary reads into reviews across the
    # whole catalog; the driver now stops before building anything.
    assert qualify_roots.hidden_component(Path("/home/op/.cache/hol-guard-gauntlet/w")) == ".cache"
    assert qualify_roots.hidden_component(tmp_path / "w") is None
    _fake_setup(monkeypatch, tmp_path, [_summary([{"id": "a", "outcome": "pass"}], True)])
    args = _args(tmp_path, work_parent=tmp_path / ".cache" / "w")
    with pytest.raises(ValueError, match="hidden folder"):
        qualify.main(args)
    assert not args.run_root.exists()


def test_existing_default_work_parent_is_not_tightened(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    work_parent = tmp_path / "gw"
    monkeypatch.setattr(qualify_roots, "DEFAULT_WORK_PARENT", work_parent)
    work_parent.mkdir(mode=0o755)
    unrelated = work_parent / "project.txt"
    unrelated.write_text("unrelated project")
    before = work_parent.stat().st_mode & 0o777
    with pytest.raises(RuntimeError, match="not private"):
        qualify.attempt_work_root(work_parent)
    assert (work_parent.stat().st_mode & 0o777) == before
    assert unrelated.read_text() == "unrelated project"
    assert list(work_parent.iterdir()) == [unrelated]

    work_parent.chmod(0o700)
    attempt = qualify.attempt_work_root(work_parent)
    assert attempt.parent == work_parent
    assert (attempt.stat().st_mode & 0o777) == 0o700


def test_missing_default_work_parent_is_created_private(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    work_parent = tmp_path / "gw"
    monkeypatch.setattr(qualify_roots, "DEFAULT_WORK_PARENT", work_parent)
    attempt = qualify.attempt_work_root(work_parent)
    assert attempt.parent == work_parent
    assert (work_parent.stat().st_mode & 0o777) == 0o700
    assert (attempt.stat().st_mode & 0o777) == 0o700
