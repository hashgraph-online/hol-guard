"""Selected DeepSeek path observations distinguish negative facts from refusals."""

# pyright: reportPrivateUsage=false

from __future__ import annotations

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

    def refused(path: Path, *args: object, **kwargs: object):
        if selected and path == tmp_path / file_name:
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

    def refused(path: Path, *args: object, **kwargs: object):
        if path == tmp_path:
            raise error_type("SYNTHETIC_PRIVATE_PATH_DO_NOT_LOG")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", refused)
    with pytest.raises(native.NativeDshValidationError) as error:
        native._regular_path(tmp_path, "missing.yml")
    assert str(error.value) == native._ERROR


def test_root_replacement_during_a_negative_observation_is_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = native._root_identity
    calls = 0

    def changed(root: Path) -> tuple[Path, int, int]:
        nonlocal calls
        calls += 1
        resolved, device, inode = original(root)
        return resolved, device, inode + (calls > 1)

    monkeypatch.setattr(native, "_root_identity", changed)
    with pytest.raises(native.NativeDshValidationError):
        native._regular_path(tmp_path, "missing.yml")
    assert calls == 2


def test_genuine_absence_nonregular_and_unsafe_paths_remain_negative(tmp_path: Path) -> None:
    root = tmp_path / "package"
    root.mkdir()
    (root / "regular.yml").write_text("fixture", encoding="utf-8")
    (root / "directory").mkdir()
    outside = tmp_path / "outside.yml"
    outside.write_text("fixture", encoding="utf-8")
    assert native._regular_path(root, "regular.yml")
    for path in ("", "missing.yml", "directory", "regular.yml/child", "../outside.yml", str(outside)):
        assert not native._regular_path(root, path), path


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
    except OSError:
        pytest.skip("symlinks unavailable on this filesystem")
    for path in ("internal-link", "external-link", "dangling-link"):
        assert not native._regular_path(root, path), path


@pytest.mark.parametrize("file_name", ["patch.yml", "index.js"])
@pytest.mark.parametrize("kind", ["missing", "directory"])
def test_selected_known_negative_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, file_name: str, kind: str
) -> None:
    package = _package(tmp_path)
    target = tmp_path / file_name
    target.unlink()
    if kind == "directory":
        target.mkdir()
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
