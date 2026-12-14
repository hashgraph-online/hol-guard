"""Keep workspace audit compatibility separate from a current resident refusal."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from codex_plugin_scanner.guard import native_workspace_inventory as inventory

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
        lambda **_kwargs: _status("workspace-inventory-v1", "workspace-inventory-audit-chunk-v1", available=available),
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
        lambda **_kwargs: _status("workspace-inventory-v1", "workspace-inventory-audit-chunk-v1"),
    )

    def transport(_request: object, _home: object, *, operation: str, **_options: object) -> dict[str, bool]:
        assert operation == "workspace_audit_target_chunk"
        return {"target_bound_exceeded": True}

    monkeypatch.setattr(inventory, "_transport", transport)
    with pytest.raises(inventory.NativeWorkspaceInventoryError, match="target exceeds the request bound"):
        inventory.native_workspace_inventory(
            SimpleNamespace(guard_home=tmp_path), tmp_path, targets_only=True, audit_chunked=True
        )
