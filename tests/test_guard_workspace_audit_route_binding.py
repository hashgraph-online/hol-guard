"""Keep workspace audit compatibility separate from a current resident refusal."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from codex_plugin_scanner.guard import native_workspace_inventory as inventory
from codex_plugin_scanner.guard import supply_chain_workspace_audit as audit
from codex_plugin_scanner.guard.config import GuardConfig

if TYPE_CHECKING:
    from pathlib import Path


def _status(*features: str, available: bool = True) -> SimpleNamespace:
    return SimpleNamespace(
        available=available,
        compatible=available,
        identity=object() if available else None,
        capabilities=SimpleNamespace(features=features) if available else None,
    )


def test_only_an_identified_older_resident_uses_the_old_inventory_operation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(inventory, "native_runtime_status", lambda **_kwargs: _status("workspace-inventory-v1"))
    operations: list[str] = []

    def transport(request: dict[str, object], _home: Path, *, operation: str, **_options: object) -> dict[str, object]:
        operations.append(operation)
        assert request["inventory_offset"] == 0
        return {
            "manifest_paths": [],
            "lockfile_paths": [],
            "sbom_paths": [],
            "inventory": [],
            "inventory_digest": "sha256:example",
            "next_offset": None,
            "diff": None,
            "lockfile_warnings": [],
            "scan_targets": [],
            "package_target": None,
        }

    monkeypatch.setattr(inventory, "_transport", transport)
    scanned = inventory.native_workspace_inventory(
        SimpleNamespace(guard_home=tmp_path), tmp_path, targets_only=True, audit_chunked=True
    )
    assert operations == ["workspace_inventory"]
    assert scanned.audit_target_chunks is None


@pytest.mark.parametrize("available", [True, False])
def test_audit_does_not_retry_an_unavailable_or_refusing_resident_as_legacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, available: bool
) -> None:
    monkeypatch.setattr(
        inventory,
        "native_runtime_status",
        lambda **_kwargs: _status("workspace-inventory-v1", "workspace-inventory-audit-chunk-v2", available=available),
    )
    operations: list[str] = []

    def transport(_request: object, _home: object, *, operation: str, **_options: object) -> object:
        operations.append(operation)
        raise inventory.NativeWorkspaceInventoryError("native operation unavailable")

    monkeypatch.setattr(inventory, "_transport", transport)
    with pytest.raises(inventory.NativeWorkspaceInventoryError, match="native operation unavailable"):
        inventory.native_workspace_inventory(
            SimpleNamespace(guard_home=tmp_path), tmp_path, targets_only=True, audit_chunked=True
        )
    assert operations == ["workspace_audit_target_chunk"]


def test_authenticated_audit_bound_marker_keeps_the_original_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        inventory,
        "native_runtime_status",
        lambda **_kwargs: _status("workspace-inventory-v1", "workspace-inventory-audit-chunk-v2"),
    )

    def transport(_request: object, _home: object, *, operation: str, **_options: object) -> dict[str, bool]:
        assert operation == "workspace_audit_target_chunk"
        return {"target_bound_exceeded": True}

    monkeypatch.setattr(inventory, "_transport", transport)
    with pytest.raises(inventory.NativeWorkspaceInventoryError, match="target exceeds the request bound"):
        inventory.native_workspace_inventory(
            SimpleNamespace(guard_home=tmp_path), tmp_path, targets_only=True, audit_chunked=True
        )


def test_local_failure_after_cloud_timeout_is_not_retried_as_cloud_auth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = SimpleNamespace(get_cloud_workspace_id=lambda: "sample-workspace")
    scanned = SimpleNamespace(
        manifest_paths=("package.json",), lockfile_paths=(), sbom_paths=(),
        inventory=({"ecosystem": "npm"},), diff=None, inventory_digest="sha256:sample",
        lockfile_warnings=(),
    )
    monkeypatch.setattr(audit, "native_workspace_inventory", lambda *_a, **_k: scanned)
    monkeypatch.setattr(audit._lsc, "build_local_supply_chain_posture", lambda *_a, **_k: {})
    monkeypatch.setattr(audit._lsc, "_resolve_guard_sync_auth_context", lambda _store: object())
    monkeypatch.setattr(audit._cloud_audit, "_should_use_cloud_workspace_audit", lambda **_k: True)
    monkeypatch.setattr(audit, "native_cloud_audit_payload", lambda *_a, **_k: {})
    monkeypatch.setattr(
        audit._cloud_audit, "_run_cloud_workspace_audit",
        lambda **_k: (None, {"code": "cloud_timeout", "message": "Cloud unavailable."}),
    )
    monkeypatch.setattr(audit, "_enrich_evaluation_packages_with_advisory_aliases", lambda payload, _store: payload)
    calls = 0

    def local(**kwargs: object) -> dict[str, object]:
        nonlocal calls
        calls += 1
        assert kwargs["record_evidence"] is True
        if calls == 1:
            raise inventory.NativeWorkspaceInventoryError("local reducer unavailable")
        return {"decision": "monitor"}

    monkeypatch.setattr(audit, "_workspace_local_evaluation", local)
    with pytest.raises(inventory.NativeWorkspaceInventoryError, match="local reducer unavailable"):
        audit.build_workspace_audit_payload(
            store=store, config=GuardConfig(guard_home=tmp_path, workspace=tmp_path), workspace_dir=tmp_path,
            now="2026-12-14T00:00:00Z", command_name="audit", sbom_paths=(),
        )
    assert calls == 1


@pytest.mark.parametrize("elapsed", [0.1, 0.3])
def test_workspace_reducer_uses_stage_deadline_and_classifies_expiry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, elapsed: float,
) -> None:
    from codex_plugin_scanner.guard import native_workspace_audit_report as report

    clock = [10.0]
    monkeypatch.setattr(inventory, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    def transport(_request: object, _home: Path, **options: object) -> None:
        assert options["deadline_monotonic"] == pytest.approx(10.2)
        clock[0] += elapsed
        raise inventory.NativeWorkspaceInventoryError("sample resident refusal")

    monkeypatch.setattr(report, "_transport", transport)
    expected = inventory.AuditDeadlineError if elapsed > 0.2 else inventory.NativeWorkspaceInventoryError
    with inventory.audit_deadline(0.2), pytest.raises(expected) as error:
        report.native_merge_workspace_evaluations([{"decision": "monitor"}], SimpleNamespace(guard_home=tmp_path))
    assert type(error.value) is expected


@pytest.mark.parametrize("ends", [[1, 2], [2, 1], [1], [True, 2]])
def test_audit_inventory_page_carries_distinct_native_intents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ends: list[int],
) -> None:
    monkeypatch.setattr(
        inventory, "native_runtime_status",
        lambda **_k: _status("workspace-inventory-v1", "workspace-inventory-audit-chunk-v2"),
    )
    names = ["sample-weather", "sample-books"]
    calls: list[str] = []

    def transport(_request: dict[str, object], _home: Path, *, operation: str, **_options: object) -> dict[str, object]:
        calls.append(operation)
        return {
            "manifest_paths": [], "lockfile_paths": [], "sbom_paths": [], "inventory": [],
            "inventory_digest": "sha256:example", "next_offset": None, "diff": None,
            "lockfile_warnings": [], "package_target": None, "audit_chunk_ends": ends,
            "scan_targets": [
                {
                    **dict.fromkeys(inventory._TARGET_OPTIONAL_STRINGS),
                    "ecosystem": "npm", "raw_spec": name, "package_name": name,
                    "extras": [], "editable": False,
                }
                for name in names
            ],
        }

    monkeypatch.setattr(inventory, "_transport", transport)
    store = SimpleNamespace(guard_home=tmp_path)
    if ends[0] is not True and ends == [1, 2]:
        scanned = inventory.native_workspace_inventory(store, tmp_path, targets_only=True, audit_chunked=True)
        assert scanned.audit_target_chunks is not None
        actual = [[item.package_name for item in chunk] for chunk in scanned.audit_target_chunks]
        assert actual == [[name] for name in names]
    else:
        with pytest.raises(inventory.NativeWorkspaceInventoryError, match="payload invalid"):
            inventory.native_workspace_inventory(store, tmp_path, targets_only=True, audit_chunked=True)
    assert calls == ["workspace_audit_target_chunk"]
