"""Selected DeepSeek path observations distinguish negative facts from refusals."""

# pyright: reportPrivateUsage=false

from __future__ import annotations

import errno
import json
from collections.abc import Callable
from pathlib import Path

import pytest

from codex_plugin_scanner import deepseek_harness_native as native
from codex_plugin_scanner import deepseek_harness_support as support
from codex_plugin_scanner.checks.deepseek_harness import run_deepseek_harness_checks
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage


def _package(root: Path) -> NormalizedPackage:
    (root / "patch.yml").write_text("example: harmless\n", encoding="utf-8")
    (root / "index.js").write_text("export const apply = 1", encoding="utf-8")
    return NormalizedPackage(
        ecosystem=Ecosystem.DEEPSEEK_HARNESS,
        package_kind="cordis-plugin",
        root_path=root,
        raw_manifest={
            "name": "fixture",
            "version": "1.2.3",
            "dsh": {"bundle": {"patch": "patch.yml"}},
            "main": "index.js",
        },
    )


@pytest.mark.parametrize("file_name", ["patch.yml", "index.js"])
@pytest.mark.parametrize(
    ("operation", "error_type"),
    [
        ("resolve", PermissionError),
        ("resolve", OSError),
        ("resolve", RuntimeError),
        ("resolve", ValueError),
        ("lstat", PermissionError),
        ("lstat", FileNotFoundError),
    ],
)
def test_selected_path_refusal_is_incomplete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    file_name: str,
    operation: str,
    error_type: type[Exception],
) -> None:
    package = _package(tmp_path)
    phases: list[str] = []
    selected = False
    real = getattr(Path, operation)
    target = tmp_path.resolve() / file_name
    observations = 0

    def refused(path: Path, *args: object, **kwargs: object):
        nonlocal observations
        if selected and path in (tmp_path / file_name, target):
            observations += 1
            # ENOENT is a genuine negative on the first leaf observation.
            # After lstat proved the leaf existed it is an uncertain race.
            if error_type is not FileNotFoundError or observations > 1:
                raise error_type("SYNTHETIC_PRIVATE_PATH_DO_NOT_LOG")
        return real(path, *args, **kwargs)

    def plan(_feature: str, _command: str, request: Callable[[], str], **_kwargs: object) -> dict[str, object]:
        nonlocal selected
        phase = json.loads(request())["phase"]
        phases.append(phase)
        assert phase == "plan"
        selected = True
        return {
            "schema": native._SCHEMA,
            "phase": "plan",
            "plan": {
                "metadata_ok": True,
                "bundle_ok": True,
                "runtime_required": True,
                "runtime_path": "index.js",
                "patches": ["patch.yml"],
            },
        }

    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("selected path refusal tried a read or Python fallback")

    monkeypatch.setattr(Path, operation, refused)
    monkeypatch.setattr(native, "runtime_answer", plan)
    monkeypatch.setattr(native, "read_text_file_within_root", unexpected)
    monkeypatch.setattr(support, "_validate_dsh_package_compat", unexpected)
    with pytest.raises(native.NativeDshValidationError) as error:
        support.validate_dsh_package(package)
    assert str(error.value) == native._ERROR
    assert phases == ["plan"]
    selected = False
    observations = 0
    checks = run_deepseek_harness_checks(package)
    assert len(checks) == 4
    assert all(not check.completed and not check.findings and check.points == 0 for check in checks)
    assert all("SYNTHETIC_PRIVATE_PATH_DO_NOT_LOG" not in check.message for check in checks)
    assert phases == ["plan", "plan"]


@pytest.mark.parametrize("error_type", [FileNotFoundError, PermissionError, RuntimeError, ValueError])
def test_unobservable_package_root_is_not_a_missing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error_type: type[Exception]
) -> None:
    real = Path.resolve
    root_before = native._root_identity(tmp_path)

    def refused(path: Path, *args: object, **kwargs: object):
        if path == tmp_path:
            raise error_type("SYNTHETIC_PRIVATE_PATH_DO_NOT_LOG")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", refused)
    with pytest.raises(native.NativeDshValidationError) as error:
        native._regular_path(tmp_path, "missing.yml", root_before)
    assert str(error.value) == native._ERROR


def test_root_replacement_during_a_negative_observation_is_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = native._root_identity
    root_before = original(tmp_path)
    calls = 0

    def changed(root: Path) -> tuple[Path, int, int]:
        nonlocal calls
        calls += 1
        resolved, device, inode = original(root)
        return resolved, device, inode + (calls > 1)

    monkeypatch.setattr(native, "_root_identity", changed)
    with pytest.raises(native.NativeDshValidationError):
        native._regular_path(tmp_path, "missing.yml", root_before)
    assert calls == 2


def test_genuine_absence_nonregular_and_unsafe_paths_remain_negative(tmp_path: Path) -> None:
    root = tmp_path / "package"
    root.mkdir()
    (root / "regular.yml").write_text("fixture", encoding="utf-8")
    (root / "directory").mkdir()
    outside = tmp_path / "outside.yml"
    outside.write_text("fixture", encoding="utf-8")
    root_before = native._root_identity(root)
    assert native._regular_path(root, "regular.yml", root_before)
    for path in ("", ".", "..", "missing.yml", "directory", "regular.yml/child", "../outside.yml", str(outside)):
        assert not native._regular_path(root, path, root_before), path


def test_symlinks_never_become_regular_selected_facts(tmp_path: Path) -> None:
    root = tmp_path / "package"
    root.mkdir()
    (root / "regular.yml").write_text("fixture", encoding="utf-8")
    outside = tmp_path / "outside.yml"
    outside.write_text("fixture", encoding="utf-8")
    try:
        (root / "internal-link").symlink_to(root / "regular.yml")
        (root / "external-link").symlink_to(outside)
        (root / "dangling-link").symlink_to(root / "missing.yml")
        (root / "looping-link").symlink_to(root / "looping-link")
    except OSError:
        pytest.skip("symlinks unavailable on this filesystem")
    root_before = native._root_identity(root)
    for path in ("internal-link", "external-link", "dangling-link", "looping-link"):
        assert not native._regular_path(root, path, root_before), path


@pytest.mark.parametrize(
    ("file_name", "kind"),
    [
        ("patch.yml", "missing"),
        ("patch.yml", "directory"),
        ("index.js", "missing"),
        ("index.js", "directory"),
        ("patch.yml", "looping_symlink"),
    ],
)
def test_selected_known_negative_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, file_name: str, kind: str
) -> None:
    package = _package(tmp_path)
    target = tmp_path / file_name
    target.unlink()
    if kind == "directory":
        target.mkdir()
    elif kind == "looping_symlink":
        try:
            target.symlink_to(target)
        except OSError:
            pytest.skip("symlinks unavailable on this filesystem")
    phases: list[str] = []
    patch_ok = file_name != "patch.yml"
    runtime_ok = file_name != "index.js"

    def answer(_feature: str, _command: str, request: Callable[[], str], **_kwargs: object) -> dict[str, object]:
        value = json.loads(request())
        phase = value["phase"]
        phases.append(phase)
        if phase == "plan":
            return {
                "schema": native._SCHEMA,
                "phase": "plan",
                "plan": {
                    "metadata_ok": True,
                    "bundle_ok": True,
                    "runtime_required": True,
                    "runtime_path": "index.js",
                    "patches": ["patch.yml"],
                },
            }
        assert phase == "finish"
        assert value["patches"] == [{"path": "patch.yml", "regular": patch_ok}]
        assert value["source"] == ("export const apply = 1" if runtime_ok else None)
        return {
            "schema": native._SCHEMA,
            "phase": "finish",
            "validation": {
                "metadata_ok": True,
                "bundle_ok": True,
                "runtime_required": True,
                "runtime_path": "index.js",
                "patch_ok": patch_ok,
                "runtime_ok": runtime_ok,
            },
        }

    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("selected negative retried Python")

    monkeypatch.setattr(native, "runtime_answer", answer)
    monkeypatch.setattr(support, "_validate_dsh_package_compat", unexpected)
    checks = run_deepseek_harness_checks(package)
    assert all(check.completed for check in checks)
    assert [check.passed for check in checks] == [True, True, patch_ok, runtime_ok]
    assert phases == ["plan", "finish"]


@pytest.mark.parametrize("when", ["plan", "between_patches", "before_finish", "during_finish"])
def test_selected_observations_cannot_mix_package_generations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    root = tmp_path / "package"
    root.mkdir()
    package = _package(root)
    (root / "second.yml").write_text("second: harmless\n", encoding="utf-8")
    package.raw_manifest["dsh"] = {"bundle": {"patch": ["patch.yml", "second.yml"]}}
    phases: list[str] = []
    observations: list[str] = []

    def replace_root() -> None:
        root.rename(tmp_path / "old-generation")
        root.mkdir()
        _package(root)
        (root / "second.yml").write_text("different: fixture\n", encoding="utf-8")

    def answer(_feature: str, _command: str, request: Callable[[], str], **_kwargs: object) -> dict[str, object]:
        phase = json.loads(request())["phase"]
        phases.append(phase)
        if phase == "plan":
            if when == "plan":
                replace_root()
            return {
                "schema": native._SCHEMA,
                "phase": "plan",
                "plan": {
                    "metadata_ok": True,
                    "bundle_ok": True,
                    "runtime_required": True,
                    "runtime_path": "index.js",
                    "patches": ["patch.yml", "second.yml"],
                },
            }
        assert when == "during_finish"
        replace_root()
        return {
            "schema": native._SCHEMA,
            "phase": "finish",
            "validation": {
                "metadata_ok": True,
                "bundle_ok": True,
                "runtime_required": True,
                "runtime_path": "index.js",
                "patch_ok": True,
                "runtime_ok": True,
            },
        }

    regular_path = native._regular_path
    read_runtime = native._read_runtime

    def observed(root_path, path, root_before):
        result = regular_path(root_path, path, root_before)
        observations.append(path)
        if when == "between_patches" and path == "patch.yml":
            replace_root()
        return result

    def read(root_path, path, root_before):
        result = read_runtime(root_path, path, root_before)
        if when == "before_finish":
            replace_root()
        return result

    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("selected root replacement retried Python")

    monkeypatch.setattr(native, "runtime_answer", answer)
    monkeypatch.setattr(native, "_regular_path", observed)
    monkeypatch.setattr(native, "_read_runtime", read)
    monkeypatch.setattr(support, "_validate_dsh_package_compat", unexpected)
    with pytest.raises(native.NativeDshValidationError) as error:
        support.validate_dsh_package(package)
    assert str(error.value) == native._ERROR
    assert phases == (["plan", "finish"] if when == "during_finish" else ["plan"])
    expected_observations = {
        "plan": [],
        "between_patches": ["patch.yml"],
        "before_finish": ["patch.yml", "second.yml", "index.js"],
        "during_finish": ["patch.yml", "second.yml", "index.js"],
    }
    assert observations == expected_observations[when]


def test_outside_parent_is_not_probed_for_a_leaf(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "package"
    root.mkdir()
    outside = tmp_path / "outside.yml"
    outside.write_text("fixture", encoding="utf-8")
    root_before = native._root_identity(root)
    real = Path.lstat

    def lstat(path: Path, *args: object, **kwargs: object):
        assert path != outside
        return real(path, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", lstat)
    assert not native._regular_path(root, "../outside.yml", root_before)


def test_parent_replacement_after_leaf_observation_is_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "package"
    root.mkdir()
    parent = root / "nested"
    parent.mkdir()
    (parent / "patch.yml").write_text("fixture", encoding="utf-8")
    root_before = native._root_identity(root)
    real = native._root_identity

    def changed(path: Path):
        resolved, device, inode = real(path)
        return resolved, device, inode + (path == parent)

    monkeypatch.setattr(native, "_root_identity", changed)
    with pytest.raises(native.NativeDshValidationError):
        native._regular_path(root, "nested/patch.yml", root_before)


def test_looping_patch_ancestors_are_stable_negatives_and_safe_aliases_stay_regular(tmp_path: Path) -> None:
    root = tmp_path / "package"
    root.mkdir()
    (root / "regular").mkdir()
    (root / "regular" / "patch.yml").write_text("fixture", encoding="utf-8")
    try:
        (root / "loop").symlink_to("loop", target_is_directory=True)
        (root / "a").symlink_to("b", target_is_directory=True)
        (root / "b").symlink_to("a", target_is_directory=True)
        (root / "alias").symlink_to("regular", target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable on this filesystem")
    root_before = native._root_identity(root)
    assert not native._regular_path(root, "loop/patch.yml", root_before)
    assert not native._regular_path(root, "a/patch.yml", root_before)
    assert native._regular_path(root, "alias/patch.yml", root_before)


def test_uncertain_parent_resolution_remains_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path.resolve()
    (root / "nested").mkdir()
    parent = root / "nested"
    root_before = native._root_identity(root)
    resolve = Path.resolve

    def refused(path: Path, *args: object, **kwargs: object):
        if path == parent:
            raise OSError(errno.ELOOP, "synthetic transient resolution failure", str(parent))
        return resolve(path, *args, **kwargs)

    # The platform realpath sees a regular directory: no stable loop can be
    # confirmed, so the selected observation cannot claim a negative.
    monkeypatch.setattr(Path, "resolve", refused)
    with pytest.raises(native.NativeDshValidationError):
        native._regular_path(root, "nested/patch.yml", root_before)


def test_selected_looping_patch_ancestor_finishes_with_completed_negative(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = _package(tmp_path)
    package.raw_manifest["dsh"] = {"bundle": {"patch": "loop/patch.yml"}}
    try:
        (tmp_path / "loop").symlink_to("loop", target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable on this filesystem")
    phases: list[str] = []

    def answer(_feature: str, _command: str, request: Callable[[], str], **_kwargs: object) -> dict[str, object]:
        value = json.loads(request())
        phase = value["phase"]
        phases.append(phase)
        common = {"metadata_ok": True, "bundle_ok": True, "runtime_required": True, "runtime_path": "index.js"}
        if phase == "plan":
            return {"schema": native._SCHEMA, "phase": "plan", "plan": {**common, "patches": ["loop/patch.yml"]}}
        assert value["patches"] == [{"path": "loop/patch.yml", "regular": False}]
        return {
            "schema": native._SCHEMA,
            "phase": "finish",
            "validation": {**common, "patch_ok": False, "runtime_ok": True},
        }

    def forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail("selected loop observation retried Python")

    monkeypatch.setattr(native, "runtime_answer", answer)
    monkeypatch.setattr(support, "_validate_dsh_package_compat", forbidden)
    checks = run_deepseek_harness_checks(package)
    assert phases == ["plan", "finish"]
    assert all(check.completed for check in checks)
    assert "DSH_BUNDLE_PATH_UNSAFE" in {finding.rule_id for check in checks for finding in check.findings}


def test_runtime_descriptor_cannot_read_replacement_then_restored_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = _package(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.js").write_text("ordinary original fixture", encoding="utf-8")
    replacement = tmp_path / "replacement"
    replacement.mkdir()
    (replacement / "index.js").write_text("export const apply = 1", encoding="utf-8")
    original = tmp_path / "original"
    package.raw_manifest["main"] = "dist/index.js"
    phases: list[str] = []

    def answer(_feature: str, _command: str, request: Callable[[], str], **_kwargs: object) -> dict[str, object]:
        phase = json.loads(request())["phase"]
        phases.append(phase)
        assert phase == "plan", "replacement runtime bytes reached finish"
        return {
            "schema": native._SCHEMA,
            "phase": "plan",
            "plan": {
                "metadata_ok": True,
                "bundle_ok": True,
                "runtime_required": True,
                "runtime_path": "dist/index.js",
                "patches": ["patch.yml"],
            },
        }

    read = native.read_text_file_within_root

    def switched(root: Path, target: Path, *, max_bytes: int, expected_identity: tuple[int, int]) -> str:
        previous = target.lstat()
        assert expected_identity == (previous.st_dev, previous.st_ino)
        dist.rename(original)
        replacement.rename(dist)
        try:
            return read(root, target, max_bytes=max_bytes, expected_identity=expected_identity)
        finally:
            dist.rename(replacement)
            original.rename(dist)

    def forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail("selected descriptor refusal retried Python")

    monkeypatch.setattr(native, "runtime_answer", answer)
    monkeypatch.setattr(native, "read_text_file_within_root", switched)
    monkeypatch.setattr(support, "_validate_dsh_package_compat", forbidden)
    with pytest.raises(native.NativeDshValidationError):
        native.native_validation(package)
    assert phases == ["plan"]
    assert (dist / "index.js").read_text(encoding="utf-8") == "ordinary original fixture"


def test_invalid_utf8_observation_finishes_only_if_stable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = _package(tmp_path)
    target = tmp_path / "index.js"
    target.write_bytes(b"\xff")
    phases: list[str] = []

    def answer(_feature: str, _command: str, request: Callable[[], str], **_kwargs: object) -> dict[str, object]:
        value = json.loads(request())
        phase = value["phase"]
        phases.append(phase)
        common = {"metadata_ok": True, "bundle_ok": True, "runtime_required": True, "runtime_path": "index.js"}
        if phase == "plan":
            return {"schema": native._SCHEMA, "phase": "plan", "plan": {**common, "patches": ["patch.yml"]}}
        assert value["source"] is None
        return {
            "schema": native._SCHEMA,
            "phase": "finish",
            "validation": {**common, "patch_ok": True, "runtime_ok": False},
        }

    def forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail("selected UTF-8 observation retried Python")

    monkeypatch.setattr(native, "runtime_answer", answer)
    monkeypatch.setattr(support, "_validate_dsh_package_compat", forbidden)
    checks = run_deepseek_harness_checks(package)
    assert phases == ["plan", "finish"]
    assert all(check.completed for check in checks)
    assert "DSH_RUNTIME_APPLY_MISSING" in {finding.rule_id for check in checks for finding in check.findings}

    read = native.read_text_file_within_root

    def changed(root: Path, source: Path, *, max_bytes: int, expected_identity: tuple[int, int]) -> str:
        try:
            return read(root, source, max_bytes=max_bytes, expected_identity=expected_identity)
        finally:
            target.write_bytes(b"changed fixture")

    phases.clear()
    monkeypatch.setattr(native, "read_text_file_within_root", changed)
    with pytest.raises(native.NativeDshValidationError):
        native.native_validation(package)
    assert phases == ["plan"]


@pytest.mark.parametrize("ancestor", [False, True])
def test_selected_long_patch_name_is_a_completed_negative(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ancestor: bool
) -> None:
    root = tmp_path.resolve()
    package = _package(root)
    name = "x" * 4096
    invalid = root / name
    try:
        invalid.lstat()
    except OSError as error:
        if error.errno != errno.ENAMETOOLONG or error.filename != str(invalid):
            pytest.skip("filesystem does not report ENAMETOOLONG for this entry")
    else:
        pytest.skip("filesystem supports this name")
    path = f"{name}/patch.yml" if ancestor else name
    package.raw_manifest["dsh"] = {"bundle": {"patch": path}}
    phases: list[str] = []

    def answer(_feature: str, _command: str, request: Callable[[], str], **_kwargs: object) -> dict[str, object]:
        value = json.loads(request())
        phase = value["phase"]
        phases.append(phase)
        common = {
            "metadata_ok": True,
            "bundle_ok": True,
            "runtime_required": True,
            "runtime_path": "index.js",
        }
        if phase == "plan":
            return {
                "schema": native._SCHEMA,
                "phase": "plan",
                "plan": {**common, "patches": [path]},
            }
        assert value["patches"] == [{"path": path, "regular": False}]
        return {
            "schema": native._SCHEMA,
            "phase": "finish",
            "validation": {**common, "patch_ok": False, "runtime_ok": True},
        }

    def forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail("selected long path retried Python")

    monkeypatch.setattr(native, "runtime_answer", answer)
    monkeypatch.setattr(support, "_validate_dsh_package_compat", forbidden)
    checks = run_deepseek_harness_checks(package)
    assert phases == ["plan", "finish"]
    assert all(check.completed for check in checks)
    assert "DSH_BUNDLE_PATH_UNSAFE" in {finding.rule_id for check in checks for finding in check.findings}


@pytest.mark.parametrize("second", [errno.EACCES, errno.ENOENT, errno.ENAMETOOLONG])
def test_transient_or_different_long_leaf_name_is_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, second: int
) -> None:
    root = tmp_path.resolve()
    root_before = native._root_identity(root)
    target = root / "patch.yml"
    real = Path.lstat
    calls = 0

    def refused(path: Path, *args: object, **kwargs: object):
        nonlocal calls
        if path == target:
            calls += 1
            filename = target if calls == 1 or second != errno.ENAMETOOLONG else root / "different.yml"
            raise OSError(errno.ENAMETOOLONG if calls == 1 else second, "fixture", str(filename))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", refused)
    with pytest.raises(native.NativeDshValidationError):
        native._regular_path(root, "patch.yml", root_before)
    assert calls == 2


@pytest.mark.parametrize("ancestor", [False, True])
def test_replaced_parent_after_long_name_observation_is_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ancestor: bool
) -> None:
    root = tmp_path.resolve()
    directory = root / "nested"
    directory.mkdir()
    root_before = native._root_identity(root)
    name = "x" * 4096
    entry = directory / name
    try:
        entry.lstat()
    except OSError as error:
        if error.errno != errno.ENAMETOOLONG:
            pytest.skip("filesystem does not report ENAMETOOLONG")
    else:
        pytest.skip("filesystem supports this name")
    real = native._root_identity
    path = f"nested/{name}/patch.yml" if ancestor else f"nested/{name}"
    calls = 0

    def changed(target: Path):
        nonlocal calls
        observed = real(target)
        if target == directory:
            calls += 1
            if not ancestor or calls > 1:
                return observed[0], observed[1], observed[2] + 1
        return observed

    monkeypatch.setattr(native, "_root_identity", changed)
    with pytest.raises(native.NativeDshValidationError):
        native._regular_path(root, path, root_before)
