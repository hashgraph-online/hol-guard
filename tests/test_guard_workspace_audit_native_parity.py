"""Compare audit intent boundaries and reports through a real resident."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from codex_plugin_scanner.guard import native_workspace_audit_report as audit_report
from codex_plugin_scanner.guard.native_workspace_audit_report import native_merge_workspace_evaluations
from codex_plugin_scanner.guard.native_workspace_inventory import native_workspace_inventory
from codex_plugin_scanner.guard.workspace_audit_legacy import _merged_evaluation, _target_chunks

if TYPE_CHECKING:
    from pathlib import Path


def test_native_workspace_intents_match_legacy_target_partition(
    native_hook_force: Path, _native_context_home: Path, tmp_path: Path
) -> None:
    components = [
        {
            "name": f"example-audit-component-{index:04}",
            "version": "1.0.0",
            "purl": f"pkg:npm/example-audit-component-{index:04}@1.0.0",
        }
        for index in range(2_000)
    ]
    (tmp_path / "example.cdx.json").write_text(
        json.dumps({"bomFormat": "CycloneDX", "components": components}), encoding="utf-8"
    )
    store = SimpleNamespace(guard_home=_native_context_home)
    older_route = native_workspace_inventory(store, tmp_path, sbom_paths=("example.cdx.json",), targets_only=True)
    native_route = native_workspace_inventory(
        store, tmp_path, sbom_paths=("example.cdx.json",), targets_only=True, audit_chunked=True
    )
    expected = tuple(_target_chunks(older_route.scan_targets))
    assert len(expected) > 1
    assert len(native_route.scan_targets) == len(components)
    assert native_route.scan_targets == older_route.scan_targets
    assert native_route.inventory_digest == older_route.inventory_digest
    assert native_route.audit_target_chunks == expected


def test_native_workspace_report_preserves_ordered_packages_and_first_strictest_metadata(
    native_hook_force: Path, _native_context_home: Path
) -> None:
    repeated = {"name": "example-package", "decision": "monitor"}
    first_reason = {"code": "example-cache-hit", "flags": ["local", "known"]}
    reordered_reason = {"flags": ["local", "known"], "code": "example-cache-hit"}
    rows: list[dict[str, object]] = [
        {"decision": "monitor", "packages": [repeated], "refresh_required": True, "reasons": [first_reason]},
        {
            "decision": "warn",
            "risk_summary": "first",
            "packages": [repeated],
            "refresh_required": False,
            "reasons": [reordered_reason, {"code": "example-other"}],
        },
        {"decision": "warn", "risk_summary": "later", "packages": [{"name": "example-second"}]},
    ]
    result = native_merge_workspace_evaluations(rows, SimpleNamespace(guard_home=_native_context_home))
    assert result is not None
    assert result == _merged_evaluation(rows)
    assert result["risk_summary"] == "first"
    assert result["packages"] == [repeated, repeated, {"name": "example-second"}]


def test_native_report_preserves_finite_decimal_through_the_bound_request(
    native_hook_force: Path, _native_context_home: Path
) -> None:
    reason = {"code": "synthetic-metric", "score": 591518443304423.2}
    rows: list[dict[str, object]] = [
        {"decision": "warn", "packages": [], "reasons": [reason, 1, 1.0, -0.0]},
        {"decision": "block", "packages": [], "reasons": [dict(reversed(tuple(reason.items()))), 0.0]},
    ]
    result = native_merge_workspace_evaluations(rows, SimpleNamespace(guard_home=_native_context_home))
    assert result is not None
    assert json.dumps(result["reasons"], sort_keys=True) == json.dumps(
        _merged_evaluation(rows)["reasons"], sort_keys=True
    )

def test_workspace_report_binds_the_number_as_opaque_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    reason = {"score": 591518443304423.2}
    rows: list[dict[str, object]] = [
        {"decision": "warn", "packages": [], "reasons": [reason]},
        {"decision": "block", "packages": [], "reasons": [reason]},
    ]

    def transport(request: dict[str, object], _home: Path, **_options: object) -> dict[str, object]:
        envelope = request["query"]
        assert isinstance(envelope, dict) and envelope["query"] == "batch_metadata"
        wire = envelope["evaluations_json"]
        assert isinstance(wire, list) and all(isinstance(item, str) for item in wire)
        assert all('"score":591518443304423.2' in item and '"packages"' not in item for item in wire)
        return {"winner": 1, "metadata": {"decision": "block", "reasons": [json.loads(wire[1])["reasons"][0]]}}

    monkeypatch.setattr(audit_report, "_transport", transport)
    result = native_merge_workspace_evaluations(rows, SimpleNamespace(guard_home=tmp_path))
    assert result == _merged_evaluation(rows)
