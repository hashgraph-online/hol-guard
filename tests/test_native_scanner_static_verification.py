"""Native static-verification selection, binding, and privacy regression cases."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from codex_plugin_scanner import verification_static_manifest as static
from codex_plugin_scanner.verification_case import VerificationCase


def expected_manifest_cases(asset: str) -> list[VerificationCase]:
    """Frozen public report from the retired Python implementation."""
    return [
        VerificationCase("manifest", "plugin.json parses", True, ".codex-plugin/plugin.json is valid JSON", "pass"),
        VerificationCase("manifest", "required fields", True, "All required manifest fields are present", "pass"),
        VerificationCase(
            "manifest",
            "interface metadata",
            False,
            "Missing interface fields: displayName, shortDescription, developerName, category",
            "schema",
        ),
        VerificationCase(
            "manifest",
            "capability enumeration",
            False,
            "interface.capabilities must be a non-empty string array",
            "schema",
        ),
        VerificationCase(
            "manifest", "interface assets", False, f"Missing or unsafe interface assets: {asset}", "asset-missing"
        ),
        VerificationCase("marketplace", "marketplace optional", True, "No marketplace manifest present", "optional"),
    ]


@pytest.mark.parametrize("dispatched", [True, False])
@pytest.mark.parametrize("include_manifest", [True, False])
def test_failed_probe_or_selected_runtime_does_not_fall_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dispatched: bool, include_manifest: bool
) -> None:
    def fail_after_selection(_feature, _command, build, **_kwargs):
        if dispatched:
            assert build() is not None
        return None

    monkeypatch.setattr(static, "runtime_answer", fail_after_selection)
    cases = static.project_static_verification(tmp_path, include_manifest=include_manifest)
    expected_components = ["manifest", "marketplace"] if include_manifest else ["marketplace"]
    assert [row.component for row in cases] == expected_components
    assert all(not row.passed and row.classification == "unavailable" for row in cases)


@pytest.mark.parametrize("corruption", [None, "sha", "disposition", "message", "extra"])
def test_bound_native_projection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, corruption: str | None) -> None:
    root = tmp_path / ".codex-plugin"
    root.mkdir()
    (root / "plugin.json").write_text(
        json.dumps(
            {
                "name": "private-plugin",
                "version": "1",
                "description": "private-description",
                "interface": {"composerIcon": "./private-asset.png"},
            }
        ),
        encoding="utf-8",
    )
    actual = expected_manifest_cases("./private-asset.png")

    def reply(_feature, _command, build, **_kwargs):
        wire = build()
        assert "private-" not in wire
        rows = [
            {
                "component": c.component,
                "name": c.name,
                "passed": c.passed,
                "classification": c.classification,
                "message": c.message.replace("./private-asset.png", "{assets}"),
            }
            for c in actual
        ]
        answer = {
            "schema": static._SCHEMA,
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "cases": rows,
        }
        if corruption == "sha":
            answer["request_sha256"] = "0" * 64
        elif corruption == "disposition":
            rows[0]["passed"] = False
        elif corruption == "message":
            next(row for row in rows if row["name"] == "interface assets")["message"] = "forged {assets}"
        elif corruption == "extra":
            rows[0]["extra"] = "unexpected"
        return answer

    monkeypatch.setattr(static, "runtime_answer", reply)
    candidate = static.project_static_verification(tmp_path, include_manifest=True)
    if corruption is None:
        assert candidate == actual
    else:
        assert [row.component for row in candidate] == ["manifest", "marketplace"]
        assert all(not row.passed and row.classification == "unavailable" for row in candidate)


@pytest.mark.usefixtures("native_hook_force")
def test_known_capacity_uses_native_chunks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "marketplace.json").write_text(
        json.dumps({"name": "synthetic", "plugins": [{"source": "./one"}, {"source": "./two"}]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(static, "_MAX_ROWS", 1)
    actual = static.project_static_verification(tmp_path, include_manifest=False)
    assert actual == [
        VerificationCase(
            "marketplace",
            "marketplace manifest parses",
            True,
            "marketplace.json is valid JSON (legacy compatibility mode)",
            "compatibility",
        ),
        VerificationCase("marketplace", "marketplace name", True, "Marketplace name is declared", "compatibility"),
        VerificationCase("marketplace", "plugins listed", True, "plugins found", "pass"),
        VerificationCase(
            "marketplace", "discovery simulation", True, "Marketplace entries are discoverable", "compatibility"
        ),
        VerificationCase(
            "marketplace",
            "policy metadata",
            False,
            "plugin[0] missing policy object; plugin[1] missing policy object",
            "schema",
        ),
    ]


def test_invalid_runtime_is_not_legacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_runtime

    status = SimpleNamespace(available=False, compatible=False, identity=None, capabilities=None)
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_k: status)
    monkeypatch.setattr(native_runtime, "native_bundled_helper_status", lambda **_k: status)
    monkeypatch.setattr(native_runtime, "_run_native_process", lambda *_a, **_k: pytest.fail("must not dispatch"))
    actual = static.project_static_verification(tmp_path, include_manifest=True)
    assert [row.component for row in actual] == ["manifest", "marketplace"]
    assert all(not row.passed and row.classification == "unavailable" for row in actual)


def test_marketplace_budget_scales_after_cold_probe(tmp_path, monkeypatch):
    (tmp_path / "marketplace.json").write_text(
        json.dumps({"name": "synthetic", "plugins": [{"source": "./entry"}] * 12}),
        encoding="utf-8",
    )
    clock = [100.0]
    calls = []

    def chunk(_manifest, market, offset, _assets, _label, deadline):
        assert len(market["plugins"]) == 1
        assert offset == len(calls)
        elapsed = 25.0 if len(calls) % 2 == 0 else 5.0
        assert deadline >= clock[0] + elapsed
        clock[0] += elapsed
        calls.append(offset)
        return [VerificationCase("marketplace", "plugins listed", True, "plugins found", "pass")]

    from types import SimpleNamespace

    monkeypatch.setattr(static, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(static, "_MAX_ROWS", 1)
    monkeypatch.setattr(static, "_project_chunk", chunk)
    actual = static.project_static_verification(tmp_path, include_manifest=False)
    assert calls == list(range(12))
    assert actual == [VerificationCase("marketplace", "plugins listed", True, "plugins found", "pass")]
