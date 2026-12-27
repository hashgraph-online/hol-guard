"""DeepSeek Harness validation uses the native plan and typed file evidence."""

# pyright: reportPrivateUsage=false

from __future__ import annotations

import errno
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from codex_plugin_scanner import deepseek_harness_native as native
from codex_plugin_scanner import deepseek_harness_support as support
from codex_plugin_scanner.checks.deepseek_harness import run_deepseek_harness_checks
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers


def _package(root: Path, **fields: object) -> NormalizedPackage:
    (root / "patch.yml").write_text("example: harmless\n", encoding="utf-8")
    return NormalizedPackage(
        ecosystem=Ecosystem.DEEPSEEK_HARNESS,
        package_kind="cordis-plugin",
        root_path=root,
        raw_manifest={
            "name": "fixture",
            "version": "1.2.3",
            "dsh": {"bundle": {"patch": "patch.yml"}},
            **fields,
        },
    )


def _require_native() -> None:
    if runtime_offers(native._FEATURE):
        return
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        pytest.fail("matching DeepSeek Harness validator runtime required")
    pytest.skip("matching DeepSeek Harness validator runtime unavailable")


@pytest.mark.parametrize(
    ("source", "runtime_fields"),
    [
        ("export async function apply() {}", {"main": "index.js"}),
        ("/* export function apply */", {"main": "index.js"}),
        ("const x = /export function apply/", {"main": "index.js"}),
        ("export { other as apply };", {"exports": {".": {"import": "index.js"}}}),
        ("module.exports = { async apply(ctx) {} };", {"main": "index.js"}),
        ("module.exports = { nested: { apply: x } };", {"main": "index.js"}),
        ("export { type apply };", {"main": "index.js"}),
        ("export const applý = 1", {"main": "index.js"}),
        ("export const apply\u0345 = 1", {"main": "index.js"}),
        ("/*x*/export const apply = 1", {"main": "index.js"}),
        ("export const apply = 1", {"main": "index.js", "exports": {"./sub": "index.js"}}),
        ("export const apply = 1", {"exports": {"z": "index.js", "a": "missing.js"}}),
        ("export const apply = 1", {"exports": {"a": "missing.js", "z": "index.js"}}),
        ("export const apply = 1", {"main": None}),
    ],
)
def test_native_dsh_projection_matches_compatibility(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str, runtime_fields: dict[str, object]
) -> None:
    _require_native()
    (tmp_path / "index.js").write_text(source, encoding="utf-8")
    package = _package(tmp_path, **runtime_fields)
    expected = support._validate_dsh_package_compat(package)

    def unexpected_legacy(_package: object) -> None:
        pytest.fail("selected runtime fell back to the compatibility validator")

    monkeypatch.setattr(support, "_validate_dsh_package_compat", unexpected_legacy)
    assert support.validate_dsh_package(package) == expected


@pytest.mark.parametrize(
    "version",
    [
        "0.1.0-preview.5",
        "0.1.0-rc.8+build.1",
        "1\u0662.2.3",
        "1.2.3-\u0662beta",
        "0.01.0",
        "\u0661.2.3",
        "1.2.3-\u0660",
    ],
)
def test_native_dsh_unicode_version_matches_compatibility(tmp_path: Path, version: str) -> None:
    _require_native()
    package = _package(tmp_path, version=version, dsh={"bundle": {"mode": "patch", "patch": "patch.yml"}})
    projected = native.native_validation(package)
    assert projected is not None
    assert support.DshValidation(*projected) == support._validate_dsh_package_compat(package)


@pytest.mark.parametrize(
    "dsh",
    [
        None,
        {"bundle": None},
        {"bundle": {}},
        {"bundle": {"patch": ["patch.yml", None]}},
        {"bundle": {"mode": "other", "patch": "patch.yml"}},
        {"bundle": {"mode": "patch", "patch": ["patch.yml", "patch.yml"]}},
    ],
)
def test_native_dsh_malformed_bundle_matches_compatibility(tmp_path: Path, dsh: object) -> None:
    _require_native()
    package = _package(tmp_path, dsh=dsh)
    projected = native.native_validation(package)
    assert projected is not None
    assert support.DshValidation(*projected) == support._validate_dsh_package_compat(package)


def test_no_runtime_uses_compatibility(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = _package(tmp_path, dsh={"bundle": {"mode": "patch", "patch": "patch.yml"}})
    monkeypatch.setattr(native, "runtime_answer", lambda *args, **kwargs: None)
    assert support.validate_dsh_package(package) == support._validate_dsh_package_compat(package)


@pytest.mark.parametrize("reply", [None, {"schema": "bad"}, {"schema": native._SCHEMA, "phase": "plan", "plan": {}}])
def test_selected_runtime_refusal_never_falls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reply: dict[str, object] | None
) -> None:
    package = _package(tmp_path)

    def fail(*_args: object, **kwargs: object) -> dict[str, object] | None:
        callback = kwargs["on_dispatch"]
        assert callable(callback)
        callback()
        return reply

    def unexpected_legacy(_package: object) -> None:
        pytest.fail("selected runtime refusal fell back")

    monkeypatch.setattr(native, "runtime_answer", fail)
    monkeypatch.setattr(support, "_validate_dsh_package_compat", unexpected_legacy)
    with pytest.raises(native.NativeDshValidationError):
        support.validate_dsh_package(package)


def test_unselected_runtime_path_never_reads_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = _package(tmp_path, main="index.js")

    def wrong_path(*_args: object, **kwargs: object) -> dict[str, object]:
        callback = kwargs["on_dispatch"]
        assert callable(callback)
        callback()
        return {
            "schema": native._SCHEMA,
            "phase": "plan",
            "plan": {
                "metadata_ok": True,
                "bundle_ok": True,
                "runtime_required": True,
                "runtime_path": "unlisted.js",
                "patches": ["patch.yml"],
            },
        }

    def unexpected_read(*_args: object, **_kwargs: object) -> str:
        pytest.fail("unlisted runtime file was opened")

    monkeypatch.setattr(native, "runtime_answer", wrong_path)
    monkeypatch.setattr(native, "read_text_file_within_root", unexpected_read)
    with pytest.raises(native.NativeDshValidationError):
        support.validate_dsh_package(package)


def test_oversized_legacy_source_is_preselection_compatibility(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "index.js").write_text("export const apply = 1;\n" + " " * native._MAX_SOURCE, encoding="utf-8")
    package = _package(tmp_path, main="index.js")

    def unexpected_native(*_args: object, **_kwargs: object) -> None:
        pytest.fail("unsupported source entered the native operation")

    monkeypatch.setattr(native, "runtime_answer", unexpected_native)
    assert support.validate_dsh_package(package).runtime_ok


def test_selected_runtime_finish_is_bound_and_does_not_reopen_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = _package(tmp_path, main="index.js")
    (tmp_path / "index.js").write_text("export const apply = 1", encoding="utf-8")
    seen: list[str] = []

    def bad_finish(_feature: str, _command: str, request: Callable[[], str], **kwargs: object) -> dict[str, object]:
        callback = kwargs["on_dispatch"]
        assert callable(callback)
        callback()
        value = json.loads(request())
        seen.append(value["phase"])
        if value["phase"] == "plan":
            return {
                "schema": native._SCHEMA,
                "phase": "plan",
                "plan": {
                    "metadata_ok": True,
                    "bundle_ok": True,
                    "patches": ["patch.yml"],
                    "runtime_path": "index.js",
                    "runtime_required": True,
                },
            }
        assert value["source"] == "export const apply = 1"
        return {
            "schema": native._SCHEMA,
            "phase": "finish",
            "validation": {
                "metadata_ok": True,
                "bundle_ok": True,
                "patch_ok": True,
                "runtime_ok": True,
                "runtime_path": "other.js",
                "runtime_required": True,
            },
        }

    monkeypatch.setattr(native, "runtime_answer", bad_finish)
    with pytest.raises(native.NativeDshValidationError):
        support.validate_dsh_package(package)
    assert seen == ["plan", "finish"]


def test_selected_pretransport_deadline_never_falls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = _package(tmp_path)

    def expired(_feature: str, _command: str, request: Callable[[], str], **_kwargs: object) -> None:
        # runtime_answer builds a request after selecting a compatible helper
        # but before the deadline/transport callback.
        request()
        return None

    def unexpected_legacy(_package: object) -> None:
        pytest.fail("a selected runtime deadline fell back")

    monkeypatch.setattr(native, "runtime_answer", expired)
    monkeypatch.setattr(support, "_validate_dsh_package_compat", unexpected_legacy)
    with pytest.raises(native.NativeDshValidationError):
        support.validate_dsh_package(package)


def test_runtime_source_changed_after_descriptor_read_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    source_path = tmp_path / "index.js"
    source_path.write_text("export const apply = 1", encoding="utf-8")
    package = _package(tmp_path, main="index.js")
    original = native.read_text_file_within_root

    def changed(root: Path, target: Path, *, max_bytes: int, expected_identity: tuple[int, int]) -> str:
        value = original(root, target, max_bytes=max_bytes, expected_identity=expected_identity)
        source_path.write_text("ordinary fixture", encoding="utf-8")
        return value

    monkeypatch.setattr(native, "read_text_file_within_root", changed)
    with pytest.raises(native.NativeDshValidationError):
        native.native_validation(package)


def test_scoped_cancellation_never_falls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = _package(tmp_path)

    def unexpected_legacy(_package: object) -> None:
        pytest.fail("cancelled scanner operation fell back")

    monkeypatch.setattr(support, "_validate_dsh_package_compat", unexpected_legacy)
    monkeypatch.setattr(native, "native_process_stop_requested", lambda: True)
    with pytest.raises(native.NativeDshValidationError):
        support.validate_dsh_package(package)


def test_oversized_manifest_falls_back_before_selection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = _package(
        tmp_path,
        description="x" * (native._MAX_MANIFEST + 1),
        dsh={"bundle": {"mode": "patch", "patch": "patch.yml"}},
    )

    def unexpected_native(*_args: object, **_kwargs: object) -> None:
        pytest.fail("oversized metadata entered native operation")

    monkeypatch.setattr(native, "runtime_answer", unexpected_native)
    assert support.validate_dsh_package(package) == support._validate_dsh_package_compat(package)


def test_scanner_selected_failure_is_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = _package(tmp_path)

    def unavailable(_feature: str, _command: str, request: Callable[[], str], **_kwargs: object) -> None:
        request()
        return None

    def unexpected_legacy(_package: object) -> None:
        pytest.fail("unavailable runtime fell back")

    monkeypatch.setattr(native, "runtime_answer", unavailable)
    monkeypatch.setattr(support, "_validate_dsh_package_compat", unexpected_legacy)
    checks = run_deepseek_harness_checks(package)
    assert len(checks) == 4
    assert all(not check.passed and not check.completed and check.points == 0 for check in checks)
    assert all(not check.findings and "unavailable" in check.message for check in checks)


@pytest.mark.parametrize("sign", [1, -1])
def test_native_integer_limit_selects_compatibility_before_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sign: int
) -> None:
    # The native parser has a fixed 4300-digit cap even when the interpreter
    # accepts larger integers. Exercise both decimal magnitudes and signs.
    get_limit = getattr(sys, "get_int_max_str_digits", None)
    set_limit = getattr(sys, "set_int_max_str_digits", None)
    original = get_limit() if get_limit is not None else None
    if set_limit is not None:
        set_limit(0)
    try:
        within = _package(tmp_path, unused={"number": sign * (10**4300 - 1)})
        outside = _package(tmp_path, unused={"number": sign * 10**4300})
        assert native._preflight(within) is not None
        assert native._preflight(outside) is None

        def unexpected_native(*_args: object, **_kwargs: object) -> None:
            pytest.fail("oversized integer entered the native operation")

        monkeypatch.setattr(native, "runtime_answer", unexpected_native)
        assert support.validate_dsh_package(outside) == support._validate_dsh_package_compat(outside)
    finally:
        if set_limit is not None and original is not None:
            set_limit(original)


@pytest.mark.parametrize("target_kind", ["missing", "directory", "invalid_utf8"])
def test_a_genuinely_missing_or_nonregular_runtime_is_a_completed_negative(tmp_path: Path, target_kind: str) -> None:
    _require_native()
    package = _package(tmp_path, main="missing.js")
    if target_kind == "directory":
        (tmp_path / "missing.js").mkdir()
    elif target_kind == "invalid_utf8":
        (tmp_path / "missing.js").write_bytes(b"\xff")
    validation = native.native_validation(package)
    assert validation is not None and validation.runtime_required and not validation.runtime_ok


@pytest.mark.parametrize("failure", ["read_error", "mutated"])
def test_selected_read_refusal_never_finishes_or_retries_python(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    source_path = tmp_path / "index.js"
    source_path.write_text("export const apply = 1", encoding="utf-8")
    package = _package(tmp_path, main="index.js")
    phases: list[str] = []

    def plan(_feature: str, _command: str, request: Callable[[], str], **_kwargs: object) -> dict[str, object]:
        phase = json.loads(request())["phase"]
        phases.append(phase)
        assert phase == "plan"
        return {
            "schema": native._SCHEMA,
            "phase": "plan",
            "plan": {
                "metadata_ok": True,
                "bundle_ok": True,
                "patches": ["patch.yml"],
                "runtime_path": "index.js",
                "runtime_required": True,
            },
        }

    read = native.read_text_file_within_root

    def refused(root: Path, target: Path, *, max_bytes: int, expected_identity: tuple[int, int]) -> str:
        if failure == "read_error":
            raise OSError("fixture read refused")
        value = read(root, target, max_bytes=max_bytes, expected_identity=expected_identity)
        source_path.write_text("ordinary changed fixture", encoding="utf-8")
        return value

    def unexpected_legacy(_package: object) -> None:
        pytest.fail("selected read refusal retried Python")

    monkeypatch.setattr(native, "runtime_answer", plan)
    monkeypatch.setattr(native, "read_text_file_within_root", refused)
    monkeypatch.setattr(support, "_validate_dsh_package_compat", unexpected_legacy)
    with pytest.raises(native.NativeDshValidationError):
        support.validate_dsh_package(package)
    assert phases == ["plan"]
    source_path.write_text("export const apply = 1", encoding="utf-8")
    checks = run_deepseek_harness_checks(package)
    assert all(not check.completed and not check.findings for check in checks)
    assert phases == ["plan", "plan"]


@pytest.mark.parametrize("ancestor", [False, True])
def test_native_long_patch_name_matches_completed_legacy_negative(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ancestor: bool
) -> None:
    _require_native()
    name = "x" * 4096
    try:
        (tmp_path.resolve() / name).lstat()
    except OSError as error:
        if error.errno != errno.ENAMETOOLONG:
            pytest.skip("filesystem does not report ENAMETOOLONG")
    else:
        pytest.skip("filesystem supports this name")
    path = f"{name}/patch.yml" if ancestor else name
    package = _package(tmp_path, dsh={"bundle": {"patch": path}})
    expected = support._validate_dsh_package_compat(package)
    assert not expected.patch_ok

    def unexpected_legacy(_package: object) -> None:
        pytest.fail("selected long patch name retried Python")

    monkeypatch.setattr(support, "_validate_dsh_package_compat", unexpected_legacy)
    assert support.validate_dsh_package(package) == expected
    checks = run_deepseek_harness_checks(package)
    assert all(check.completed for check in checks)
    assert "DSH_BUNDLE_PATH_UNSAFE" in {finding.rule_id for check in checks for finding in check.findings}
