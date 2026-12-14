"""Compare audit intent boundaries and reports through a real resident."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING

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
