"""Real selected-wheel persistence parity for an authorized synthetic store."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard.consumer.service import _persist_detected
from codex_plugin_scanner.guard.models import GuardArtifact
from codex_plugin_scanner.guard.native_guard_store import CONSUMER_PERSISTENCE_FEATURE
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.store import GuardStore

_STAMP = "2026-12-31T00:00:00Z"


def assert_installed_consumer_persistence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    status = native_runtime_status()
    assert status.capabilities is not None
    assert (CONSUMER_PERSISTENCE_FEATURE in status.capabilities.features) == (kind == "current")
    store = GuardStore(tmp_path / "consumer-guard")
    artifact = GuardArtifact("fixture", "Fixture", "codex", "skill", "project", "example/SKILL.md")
    evidence = {
        "current_hash": "current",
        "previous_hash": "previous",
        "changed": True,
        "changed_fields": ["publisher"],
        "capability_snapshot": {"network_hosts": []},
        "provenance": {"source": "fixture"},
    }
    calls: list[str] = []
    real = store._native_store_call_selected

    def observed(method, args, **kwargs):
        calls.append(method)
        return real(method, args, **kwargs)

    with monkeypatch.context() as p:
        p.setattr(store, "_native_store_call_selected", observed)
        _persist_detected(
            store,
            "codex",
            artifact,
            evidence,
            artifact.to_dict(),
            policy_action="allow",
            approved=True,
            advance_snapshot=True,
            cache_provenance=True,
            now=_STAMP,
        )
    assert calls == (
        ["record_consumer_artifact_persistence"]
        if kind == "current"
        else [
            "record_inventory_artifact",
            "save_artifact_capability",
            "upsert_provenance_cache",
            "record_artifact_diff",
            "save_artifact_snapshot",
        ]
    )
    assert store.get_snapshot("codex", "fixture") == {**artifact.to_dict(), "artifact_hash": "current"}
    item = store.list_inventory("codex")[0]
    assert item["artifact_id"] == "fixture" and item["artifact_hash"] == "current"
    assert item["last_policy_action"] == "allow"
    assert store.get_artifact_capability("codex", "fixture") is not None
    _persist_detected(
        store,
        "codex",
        artifact,
        {**evidence, "current_hash": "changed"},
        artifact.to_dict(),
        policy_action="block",
        approved=False,
        advance_snapshot=False,
        cache_provenance=True,
        now=_STAMP,
    )
    assert store.get_snapshot("codex", "fixture") == {**artifact.to_dict(), "artifact_hash": "current"}
    assert store.list_inventory("codex")[0]["last_policy_action"] == "block"
