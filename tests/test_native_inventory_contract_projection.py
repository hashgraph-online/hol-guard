"""The combined inventory export uses a single bound native answer or prior compatibility."""

from __future__ import annotations

import json
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from codex_plugin_scanner.guard import inventory_contract as contract
from codex_plugin_scanner.guard import inventory_contract_redaction as redaction
from codex_plugin_scanner.guard.native_inventory_url_redaction import NativeInventoryUrlRedactionError
from codex_plugin_scanner.guard.native_runner_authority import NativeRunnerAuthorityError


@unittest.skipUnless(
    sys.implementation.name == "cpython" and sys.version_info[:2] in ((3, 12), (3, 13)),
    "combined projection is selected only on supported CPython versions",
)
class TestNativeInventoryContractProjection(unittest.TestCase):
    def setUp(self) -> None:
        self.status = SimpleNamespace(
            available=True,
            compatible=True,
            identity=object(),
            capabilities=SimpleNamespace(features=(redaction._CONTRACT_PROJECTION_FEATURE,)),
        )
        self.snapshot = contract.GuardAgentInventorySnapshot(
            snapshot_id="fixture",
            agent_id="synthetic",
            agent_type="codex",
            generated_at="2026-12-31T12:00:00+01:00",
        )

    def test_selected_combined_route_no_legacy_replay(self) -> None:
        output = {"snapshotId": "fixture", "generatedAt": "2026-12-31T11:00:00Z"}
        with (
            patch("codex_plugin_scanner.guard.native_context._native_runtime_status_memo", return_value=self.status),
            patch(
                "codex_plugin_scanner.guard.native_runner_authority.native_runner_authority",
                return_value={"safe": True, "value": json.dumps(output)},
            ) as owner,
            patch.object(contract, "_safe_json", side_effect=AssertionError("legacy route called")),
        ):
            self.assertEqual(contract.serialize_inventory_snapshot(self.snapshot), output)
        owner.assert_called_once()
        kind, args = owner.call_args.args
        self.assertEqual(kind, "inventory_export_redaction")
        self.assertEqual(args["op"], "serialize_contract")
        self.assertEqual(args["python_minor"], sys.version_info.minor)
        self.assertEqual(json.loads(args["value"])["snapshot_id"], "fixture")
        self.assertEqual(owner.call_args.kwargs["extra_features"], (redaction._CONTRACT_PROJECTION_FEATURE,))

    def test_prior_and_unsupported_values_select_compatibility_before_dispatch(self) -> None:
        prior = SimpleNamespace(
            available=True, compatible=True, identity=object(), capabilities=SimpleNamespace(features=())
        )
        with (
            patch("codex_plugin_scanner.guard.native_context._native_runtime_status_memo", return_value=prior),
            patch("codex_plugin_scanner.guard.native_runner_authority.native_runner_authority") as owner,
        ):
            self.assertEqual(redaction.serialize_native_inventory_contract({"fixture": 1}), (None, None))
            owner.assert_not_called()
        with (
            patch("codex_plugin_scanner.guard.native_context._native_runtime_status_memo", return_value=self.status),
            patch("codex_plugin_scanner.guard.native_runner_authority.native_runner_authority") as owner,
        ):
            self.assertIsNone(redaction.serialize_native_inventory_contract({"fixture": "x" * (128 * 1024)})[0])
            self.assertIsNone(redaction.serialize_native_inventory_contract({"fixture": {"é_key": 1}})[0])
            owner.assert_not_called()

    def test_selected_malformed_or_unavailable_answer_never_replays(self) -> None:
        invalid = [
            {},
            {"safe": 1, "value": "{}"},
            {"safe": True, "value": "[]"},
            {"safe": True, "value": '{"a":1,"a":2}'},
            {"safe": True, "value": "{invalid"},
            {"safe": True, "value": "{}", "extra": True},
            {"safe": False, "value": "{}"},
        ]
        with (
            patch("codex_plugin_scanner.guard.native_context._native_runtime_status_memo", return_value=self.status),
            patch.object(contract, "_safe_json", side_effect=AssertionError("legacy route called")),
        ):
            for answer in invalid:
                with (
                    self.subTest(answer=answer),
                    patch(
                        "codex_plugin_scanner.guard.native_runner_authority.native_runner_authority",
                        return_value=answer,
                    ) as owner,
                    self.assertRaises(NativeInventoryUrlRedactionError),
                ):
                    contract.serialize_inventory_snapshot(self.snapshot)
                owner.assert_called_once()
            with (
                patch(
                    "codex_plugin_scanner.guard.native_runner_authority.native_runner_authority",
                    side_effect=NativeRunnerAuthorityError("synthetic"),
                ) as owner,
                self.assertRaises(NativeInventoryUrlRedactionError),
            ):
                contract.serialize_inventory_snapshot(self.snapshot)
            owner.assert_called_once()

    def test_native_unsafe_result_keeps_original_public_refusal(self) -> None:
        with (
            patch("codex_plugin_scanner.guard.native_context._native_runtime_status_memo", return_value=self.status),
            patch(
                "codex_plugin_scanner.guard.native_runner_authority.native_runner_authority",
                return_value={"safe": False},
            ) as owner,
            patch.object(contract, "_safe_json", side_effect=AssertionError("legacy route called")),
            self.assertRaisesRegex(ValueError, "Inventory snapshot serialization produced unsafe payload."),
        ):
            contract.serialize_inventory_snapshot(self.snapshot)
        owner.assert_called_once()

    def test_current_fallback_encodes_full_input_once(self) -> None:
        from dataclasses import replace

        raw_encode = redaction._json_text
        for report in ({"é_key": "fixture"}, {"redacted_fields": ["x" * (128 * 1024)]}):
            snapshot = replace(self.snapshot, redaction_report=report)
            full_encodes = 0

            def count(value: object) -> str:
                nonlocal full_encodes
                if isinstance(value, dict) and value.get("snapshot_id") == "fixture":
                    full_encodes += 1
                return raw_encode(value)

            def owner(args: dict[str, object]) -> dict[str, object]:
                if args["op"] == "safe_json":
                    return {"value": args["value"]}
                self.assertEqual(args["op"], "assert_payload_safe")
                return {"safe": True}

            with (
                patch(
                    "codex_plugin_scanner.guard.native_context._native_runtime_status_memo", return_value=self.status
                ),
                patch.object(redaction, "_json_text", count),
                patch.object(redaction, "_native_export_redaction", owner),
            ):
                payload = contract.serialize_inventory_snapshot(snapshot)
            self.assertEqual(payload["snapshotId"], "fixture")
            self.assertEqual(full_encodes, 1)
