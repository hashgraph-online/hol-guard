"""Whole Gemini category parity, opaque labels and no replay of observations."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path

import pytest

from codex_plugin_scanner.checks import category_native, gemini
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage
from codex_plugin_scanner.guard.native_runtime import native_runtime_status


def _package(tmp_path: Path) -> NormalizedPackage:
    command = "private-__hol_scanner_slot_2__.toml"
    (tmp_path / command).write_text("prompt = [invalid", encoding="utf-8")
    return NormalizedPackage(
        Ecosystem.GEMINI,
        "extension",
        tmp_path,
        raw_manifest={
            "name": "private-manifest-name",
            "version": "private-version-__hol_scanner_slot_3__",
            "contextFileName": "private-missing-context",
            "mcpServers": {
                "first": {"url": "https://example.invalid", "httpUrl": "http://localhost:8"},
                "second": {"url": "https://private-user:private-password@example.invalid"},
                "third": {"url": "http://example.invalid"},
            },
            "excludeTools": [1],
        },
        components={"commands": (command, command, "missing.toml")},
        metadata={"hooks_incomplete": "true"},
    )


def test_gemini_native_category_matches_exact_legacy_with_local_labels(
    tmp_path: Path, native_hook_force: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = _package(tmp_path)
    legacy = gemini._legacy_gemini_checks(package)
    actual = category_native.runtime_answer
    seen = []

    def observe(feature, command, prepare, **kwargs):
        assert feature == "native-scanner-gemini-category-v1"
        assert command == "scanner-category-validation"

        def bound_prepare():
            request = prepare()
            assert isinstance(request, str)
            for private in ("private-", "example.invalid", "missing.toml", str(tmp_path)):
                assert private not in request
            envelope = json.loads(request)
            assert envelope["slot_count"] == 7 and envelope["category"] == "gemini"
            assert envelope["facts"]["transport_hardened"] == [True, True, False, False]
            seen.append(request)
            return request

        result = actual(feature, command, bound_prepare, **kwargs)
        assert result is not None
        return result

    def no_fallback(*args, **kwargs):
        pytest.fail("selected current native category unexpectedly fell back")

    status = native_runtime_status()
    assert status.identity is not None and status.identity.path.resolve() == native_hook_force.resolve()
    assert status.capabilities is not None
    assert "native-scanner-gemini-category-v1" in status.capabilities.features
    monkeypatch.setattr(category_native, "runtime_answer", observe)
    monkeypatch.setattr(gemini, "_legacy_gemini_checks", no_fallback)
    assert gemini.run_gemini_checks(package) == legacy
    assert len(seen) == 1


@pytest.mark.parametrize("mode", ["old", "captured_limit"])
def test_gemini_legacy_fallback_observes_toml_only_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    package = _package(tmp_path)
    expected = gemini._legacy_gemini_checks(package)
    read_text = Path.read_text
    reads = []

    def read(path, **kwargs):
        if path.parent == tmp_path:
            reads.append(path.name)
        return read_text(path, **kwargs)

    def unavailable(_feature, _command, prepare, **kwargs):
        if mode == "old":
            return None
        request = prepare()
        assert isinstance(request, str)
        kwargs["on_dispatch"]()
        return {
            "schema": "guard-scanner-category-result.v1",
            "category": "gemini",
            "request_sha256": hashlib.sha256(request.encode("ascii")).hexdigest(),
            "result": "output_limit",
        }

    monkeypatch.setattr(Path, "read_text", read)
    monkeypatch.setattr(category_native, "runtime_answer", unavailable)
    assert gemini.run_gemini_checks(package) == expected
    assert reads == list(package.components["commands"])


@pytest.mark.parametrize("present", [False, True])
@pytest.mark.parametrize("index,max_points", [(1, 5), (3, 4)])
def test_gemini_native_applicability_is_bound_to_observed_category(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, present: bool, index: int, max_points: int
) -> None:
    commands: tuple[str, ...] = ()
    servers: dict[str, object] = {}
    if present:
        (tmp_path / "valid.toml").write_text('prompt = "synthetic"', encoding="utf-8")
        commands = ("valid.toml",)
        servers = {"local": {"url": "http://localhost:8"}}
    package = NormalizedPackage(
        Ecosystem.GEMINI,
        "extension",
        tmp_path,
        raw_manifest={"name": "synthetic", "version": "1.2.3", "mcpServers": servers},
        components={"commands": commands},
    )
    rows = [asdict(row) for row in gemini._legacy_gemini_checks(package)]
    assert rows[index]["applicable"] is present
    # A shape-valid, internally consistent but wrong applicability must not
    # change the category denominator or omit an observed applicable check.
    rows[index].update(
        applicable=not present,
        points=0 if present else max_points,
        max_points=0 if present else max_points,
    )

    def malformed(_feature, _command, prepare, **kwargs):
        request = prepare()
        assert isinstance(request, str)
        kwargs["on_dispatch"]()
        return {
            "schema": "guard-scanner-category-result.v1",
            "category": "gemini",
            "request_sha256": hashlib.sha256(request.encode("ascii")).hexdigest(),
            "checks": rows,
        }

    monkeypatch.setattr(category_native, "runtime_answer", malformed)
    with pytest.raises(category_native.NativeCategoryValidationError):
        gemini.run_gemini_checks(package)


@pytest.mark.parametrize("captures", [0, 2])
def test_selected_category_requires_one_observation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, captures: int
) -> None:
    package = _package(tmp_path)

    def malformed_transport(_category, prepare, *_args, **_kwargs):
        for _ in range(captures):
            assert prepare() is not None
        return ()

    monkeypatch.setattr(gemini, "run_native_category", malformed_transport)
    with pytest.raises(category_native.NativeCategoryValidationError, match="exactly one"):
        gemini.run_gemini_checks(package)
