"""Whole Gemini category parity, opaque labels and no replay of observations."""

from __future__ import annotations

import base64
import json
from dataclasses import asdict
from pathlib import Path

import pytest
from codex_plugin_scanner.checks import category_native, category_page, gemini
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from tests import scanner_gemini_historical as historical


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
    legacy = historical._legacy_gemini_checks(package)
    actual = category_page.category_transport
    seen = []

    def observe():
        project = actual()

        def send(category, facts, slots):
            assert category == "gemini"
            wire = json.dumps(facts)
            for private in ("private-", "example.invalid", "missing.toml", str(tmp_path)):
                assert private not in wire
            assert len(slots) == 7
            assert list(base64.b64decode(facts["transport_hardened"])) == [1, 1, 0, 0]
            seen.append(wire)
            return project(category, facts, slots)

        return send

    status = native_runtime_status()
    assert status.identity is not None and status.identity.path.resolve() == native_hook_force.resolve()
    monkeypatch.setattr(category_page, "category_transport", observe)
    assert not hasattr(gemini, "_legacy_gemini_checks")
    assert gemini.run_gemini_checks(package) == legacy
    assert len(seen) == 1


@pytest.mark.parametrize("mode", ["missing_helper", "captured_limit"])
def test_gemini_native_refusal_observes_toml_only_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    package = _package(tmp_path)
    read_text = Path.read_text
    reads = []

    def read(path, **kwargs):
        if path.parent == tmp_path:
            reads.append(path.name)
        return read_text(path, **kwargs)

    def unavailable(*_args):
        raise category_native.NativeCategoryValidationError(mode)

    monkeypatch.setattr(Path, "read_text", read)
    monkeypatch.setattr(category_page, "category_transport", lambda: unavailable)
    with pytest.raises(category_native.NativeCategoryValidationError):
        gemini.run_gemini_checks(package)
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
    rows = [asdict(row) for row in historical._legacy_gemini_checks(package)]
    assert rows[index]["applicable"] is present
    # A shape-valid, internally consistent but wrong applicability must not
    # change the category denominator or omit an observed applicable check.
    rows[index].update(
        applicable=not present,
        points=0 if present else max_points,
        max_points=0 if present else max_points,
    )

    monkeypatch.setattr(category_page, "category_transport", lambda: lambda *_args: rows)
    with pytest.raises(category_native.NativeCategoryValidationError):
        gemini.run_gemini_checks(package)


def test_selected_category_refuses_wrong_check_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = _package(tmp_path)
    monkeypatch.setattr(category_page, "category_transport", lambda: lambda *_args: [])
    with pytest.raises(category_native.NativeCategoryValidationError, match="count mismatch"):
        gemini.run_gemini_checks(package)
