"""Consumer artifact persistence selects once and never replays a selected write."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock, patch

from codex_plugin_scanner.guard.models import GuardArtifact
from codex_plugin_scanner.guard.native_guard_store import (
    CONSUMER_PERSISTENCE_FEATURE,
    CONSUMER_PERSISTENCE_UNSUPPORTED,
    GUARD_STORE_FEATURE,
    HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE,
)
from codex_plugin_scanner.guard.store_inventory import StoreInventoryMixin

_CURRENT_FEATURES = (GUARD_STORE_FEATURE, CONSUMER_PERSISTENCE_FEATURE, HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE)


class TestConsumerArtifactPersistence(unittest.TestCase):
    def setUp(self) -> None:
        self.probe = SimpleNamespace(_native_store_call_selected=Mock(return_value=None))
        self.artifact = GuardArtifact("fixture", "Fixture", "codex", "skill", "project", "example/SKILL.md")
        self.evidence = {
            "current_hash": "current",
            "previous_hash": "previous",
            "changed": True,
            "changed_fields": ["publisher"],
            "capability_snapshot": {"network_hosts": []},
            "provenance": {"source": "fixture"},
        }
        self.status = SimpleNamespace(
            available=True,
            compatible=True,
            identity=object(),
            capabilities=SimpleNamespace(features=_CURRENT_FEATURES),
        )

    def call(self, **changes: object) -> bool:
        args = dict(
            artifact=self.artifact,
            harness="codex",
            evidence=self.evidence,
            snapshot={"artifact_id": "fixture"},
            policy_action="allow",
            approved=True,
            advance_snapshot=True,
            cache_provenance=True,
            now="2026-12-31T00:00:00Z",
        )
        args.update(changes)
        return StoreInventoryMixin.try_record_consumer_artifact_persistence(self.probe, **args)

    def test_selected_wire_preserves_complete_original_fields(self) -> None:
        with patch("codex_plugin_scanner.guard.native_runtime.native_runtime_status", return_value=self.status):
            self.assertTrue(self.call())
        self.probe._native_store_call_selected.assert_called_once()
        method, args = self.probe._native_store_call_selected.call_args.args
        self.assertEqual(method, "record_consumer_artifact_persistence")
        self.assertIs(self.probe._native_store_call_selected.call_args.kwargs["selected_runtime_status"], self.status)
        self.assertEqual(args["inventory"]["artifact_id"], "fixture")
        self.assertEqual(args["inventory"]["artifact_hash"], "current")
        self.assertEqual(json.loads(args["snapshot_json"])["artifact_hash"], "current")
        self.assertEqual(json.loads(args["diff"]["changed_fields_json"]), ["publisher"])
        self.assertEqual(json.loads(args["provenance_json"]), {"source": "fixture"})

    def test_denied_does_not_advance_and_inventory_only_does_not_cache(self) -> None:
        with patch("codex_plugin_scanner.guard.native_runtime.native_runtime_status", return_value=self.status):
            self.assertTrue(self.call(policy_action="block", approved=False, advance_snapshot=False))
            self.assertIsNone(self.probe._native_store_call_selected.call_args.args[1]["snapshot_json"])
            disabled = replace(
                self.artifact, metadata={"enabled": False}, runtime_private_metadata={"inventory_only": True}
            )
            self.assertTrue(
                self.call(artifact=disabled, snapshot=disabled.to_dict(), approved=False, cache_provenance=False)
            )
            self.assertIsNone(self.probe._native_store_call_selected.call_args.args[1]["provenance_json"])

    def test_prior_or_unrepresentable_payload_stays_on_old_route(self) -> None:
        prior = SimpleNamespace(
            available=True, compatible=True, identity=object(), capabilities=SimpleNamespace(features=())
        )
        with patch("codex_plugin_scanner.guard.native_runtime.native_runtime_status", return_value=prior):
            self.assertFalse(self.call())
        with patch("codex_plugin_scanner.guard.native_runtime.native_runtime_status", return_value=self.status):
            self.assertFalse(self.call(harness="other"))
            self.assertFalse(self.call(approved=False))
            self.assertFalse(self.call(snapshot={"numeric": float("nan")}))
            self.assertFalse(self.call(snapshot={"label": "\ud800"}))
        self.probe._native_store_call_selected.assert_not_called()

    def test_valid_astral_character_uses_atomic_write(self) -> None:
        with patch("codex_plugin_scanner.guard.native_runtime.native_runtime_status", return_value=self.status):
            self.assertTrue(self.call(snapshot={"label": "fixture🌱"}))
        self.assertEqual(
            json.loads(self.probe._native_store_call_selected.call_args.args[1]["snapshot_json"])["label"], "fixture🌱"
        )

    def test_uncertain_selected_write_never_reports_legacy_route(self) -> None:
        self.probe._native_store_call_selected.side_effect = RuntimeError("synthetic unavailable")
        with (
            patch("codex_plugin_scanner.guard.native_runtime.native_runtime_status", return_value=self.status),
            self.assertRaisesRegex(RuntimeError, "synthetic unavailable"),
        ):
            self.call()
        self.probe._native_store_call_selected.assert_called_once()


def test_actual_consumer_persistence_caller_selects_once_or_reuses_legacy() -> None:
    from codex_plugin_scanner.guard.consumer import service

    class Probe(StoreInventoryMixin):
        def __init__(self, answer: object) -> None:
            self.calls: list[str] = []
            self.answer = answer

        def _native_store_call(self, method, args) -> None:
            self.calls.append(method)

        def _native_store_call_selected(self, method, args, *, selected_runtime_status) -> object:
            self.calls.append(method)
            return self.answer

    artifact = GuardArtifact("fixture", "Fixture", "codex", "skill", "project", "example/SKILL.md")
    evidence = {
        "current_hash": "current",
        "previous_hash": "previous",
        "changed": True,
        "changed_fields": ["publisher"],
        "capability_snapshot": {"network_hosts": []},
        "provenance": {"source": "fixture"},
    }
    legacy = [
        "record_inventory_artifact",
        "save_artifact_capability",
        "upsert_provenance_cache",
        "record_artifact_diff",
        "save_artifact_snapshot",
    ]
    for features, answer, expected in (
        (_CURRENT_FEATURES, None, ["record_consumer_artifact_persistence"]),
        ((), None, legacy),
        ((GUARD_STORE_FEATURE, CONSUMER_PERSISTENCE_FEATURE), None, legacy),
        (_CURRENT_FEATURES, CONSUMER_PERSISTENCE_UNSUPPORTED, ["record_consumer_artifact_persistence", *legacy]),
    ):
        probe = Probe(answer)
        status = SimpleNamespace(
            available=True, compatible=True, identity=object(), capabilities=SimpleNamespace(features=features)
        )
        with (
            patch.object(service, "GuardStore", Probe),
            patch("codex_plugin_scanner.guard.native_runtime.native_runtime_status", return_value=status),
        ):
            service._persist_detected(
                probe,
                "codex",
                artifact,
                evidence,
                artifact.to_dict(),
                policy_action="allow",
                approved=True,
                advance_snapshot=True,
                cache_provenance=True,
                now="2026-12-31T00:00:00Z",
            )
        assert probe.calls == expected
