"""Exercise the actual selected native inventory export from the installed wheel."""

from __future__ import annotations

import sys
from dataclasses import asdict
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import inventory_contract, native_context, native_runner_authority
from codex_plugin_scanner.guard.inventory_contract_redaction import _CONTRACT_PROJECTION_FEATURE
from codex_plugin_scanner.guard.native_runtime import native_runtime_status


def assert_installed_inventory_contract_projection(home: Path, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    status = native_runtime_status()
    assert status.capabilities is not None
    assert (_CONTRACT_PROJECTION_FEATURE in status.capabilities.features) == (kind == "current")
    snapshot = inventory_contract.GuardAgentInventorySnapshot(
        snapshot_id="inventory-fixture",
        agent_id="synthetic",
        agent_type="codex",
        generated_at="2026-12-31T12:00:00.1234567+00:30:45",
        items=(
            inventory_contract.GuardAgentInventoryItem(
                item_id="one",
                item_kind="skill",
                display_name="Fixture",
                description="Inventory fixture",
                source_fingerprint="fixture",
                content_hash="fixture",
                capability_categories=(),
                metadata={"raw_key": "preserve", "token": "synthetic", "localPath": "/tmp/example-inventory"},
            ),
        ),
        redaction_report={"rawSecretsIncluded": False, "redacted_fields": ["fixture"]},
    )
    token = native_context.bind_context_digest_home(home, remember=False)
    try:
        raw = inventory_contract._safe_json(asdict(snapshot))
        expected = inventory_contract._inventory_contract_json(raw)
        inventory_contract._assert_serialized_inventory_payload_safe(expected)
        calls: list[str] = []
        real = native_runner_authority.native_runner_authority

        def observe(kind: str, args: dict[str, object], **kwargs):
            if kind == "inventory_export_redaction":
                calls.append(str(args["op"]))
            return real(kind, args, **kwargs)

        with monkeypatch.context() as patches:
            patches.setattr(native_runner_authority, "native_runner_authority", observe)
            actual = inventory_contract.serialize_inventory_snapshot(snapshot)
        assert actual == expected
        assert actual["generatedAt"] == "2026-12-31T11:29:15.123456Z"
        selected = (
            kind == "current" and sys.implementation.name == "cpython" and sys.version_info[:2] in ((3, 12), (3, 13))
        )
        assert calls == (["serialize_contract"] if selected else ["safe_json", "assert_payload_safe"])
    finally:
        native_context.reset_context_digest_home(token)
