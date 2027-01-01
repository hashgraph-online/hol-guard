"""Bound native skill layout results to their exact local request."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.checks import skill_resources as layout


def test_prior_layout_uses_existing_walker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "assets").write_text("synthetic", encoding="utf-8")
    monkeypatch.setattr(layout, "_native_layout_available", lambda: False)
    monkeypatch.setattr(layout, "runtime_answer", Mock(side_effect=AssertionError("unexpected dispatch")))
    check, gap = layout.check_skill_resources(tmp_path, "fixture")
    assert not check.completed and gap and gap.status == "partial"
    assert len(check.findings) == 1 and "assets" in check.findings[0].description


@pytest.mark.parametrize("corruption", [None, "digest", "missing", "order", "unknown", "extra", "none"])
def test_bound_native_layout_issues(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, corruption: str | None) -> None:
    monkeypatch.setattr(layout, "_native_layout_available", lambda: True)
    monkeypatch.setattr(layout, "_legacy_layout_issues", Mock(side_effect=AssertionError("legacy replay")))

    def reply(feature, command, wire, **kwargs):
        assert feature == layout._FEATURE and command == "scanner-skill-resource-layout"
        expected_path = str(tmp_path.absolute())
        raw = expected_path.encode("utf-16-le", "surrogatepass") if os.name == "nt" else os.fsencode(expected_path)
        assert json.loads(wire) == {
            "schema": layout._SCHEMA,
            "was_absolute": True,
            "path_encoding": "utf16le" if os.name == "nt" else "os_bytes",
            "path_hex": raw.hex(),
        }
        rows = [
            {"name": "scripts", "issue": "entry_limit"},
            {"name": "references", "issue": None},
            {"name": "assets", "issue": "not_directory"},
        ]
        result = {
            "schema": layout._SCHEMA,
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "directories": rows,
        }
        if corruption == "digest":
            result["request_sha256"] = "0" * 64
        elif corruption == "missing":
            rows.pop()
        elif corruption == "order":
            rows.reverse()
        elif corruption == "unknown":
            rows[0]["issue"] = "synthetic-private-value"
        elif corruption == "extra":
            rows[0]["extra"] = "synthetic-private-value"
        elif corruption == "none":
            return None
        return result

    monkeypatch.setattr(layout, "runtime_answer", reply)
    check, gap = layout.check_skill_resources(tmp_path, "fixture")
    assert not check.passed and not check.completed and gap and gap.status == "partial"
    if corruption is None:
        assert len(check.findings) == 2
        assert "entry limit" in check.findings[0].description
        assert "assets" in check.findings[1].description
    else:
        assert len(check.findings) == 3
        assert all("could not be inspected" in row.description for row in check.findings)
    assert "synthetic-private-value" not in repr((check, gap))


def test_native_probe_failure_is_partial_without_legacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(layout, "_native_layout_available", lambda: None)
    monkeypatch.setattr(layout, "_legacy_layout_issues", Mock(side_effect=AssertionError("legacy replay")))
    monkeypatch.setattr(layout, "runtime_answer", Mock(side_effect=AssertionError("unexpected dispatch")))
    check, gap = layout.check_skill_resources(tmp_path, "fixture")
    assert not check.completed and not check.passed and gap and gap.status == "partial"
    assert len(check.findings) == 3


@pytest.mark.parametrize(
    "case,expected",
    [
        ("current", True),
        ("current_missing", None),
        ("invalid_version", None),
        ("prior", False),
        ("prior_invalid", None),
        ("override_mismatch", None),
    ],
)
def test_layout_runtime_selection_requires_witnessed_prior(tmp_path, monkeypatch, case, expected):
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_runtime, native_runtime_absence

    identity = SimpleNamespace(path=tmp_path / "runtime")
    prior = case in {"prior", "prior_invalid", "override_mismatch"}
    caps = SimpleNamespace(
        runtime_version="3.62.0" if prior else "3.63.0",
        build_sha="a" * 40,
        protocol_version=1,
        rule_digest="b" * 64,
        features=(layout._FEATURE,) if case == "current" else (),
    )
    if case == "invalid_version":
        caps.runtime_version = "unknown-runtime"
    status = SimpleNamespace(
        available=True, compatible=True, identity=identity, capabilities=caps, mode="force", manifest=None
    )
    manifest = SimpleNamespace(
        package_version=caps.runtime_version,
        source_sha=caps.build_sha,
        protocol_version=1,
        rule_digest=caps.rule_digest,
    )
    if case == "prior_invalid":
        manifest.source_sha = "c" * 40
    monkeypatch.setattr(layout, "__version__", "3.63.0")
    monkeypatch.setattr(native_runtime, "native_runtime_status", Mock(return_value=status))
    monkeypatch.setattr(native_runtime_absence, "native_runtime_hostless", Mock(return_value=False))
    monkeypatch.setattr(native_runtime, "_manifest_for_bundled_identity", Mock(return_value=(manifest, None)))
    monkeypatch.setenv(
        "HOL_GUARD_NATIVE_BINARY", str(tmp_path / "other" if case == "override_mismatch" else identity.path)
    )
    assert layout._native_layout_available() is expected
