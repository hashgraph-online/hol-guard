"""Unit compatibility and trust boundaries for inert authors' metadata."""

from __future__ import annotations

import base64
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from codex_plugin_scanner.guard.extension_builder import discover as module
from codex_plugin_scanner.guard.extension_builder import discovery_native as native
from codex_plugin_scanner.guard.extension_builder.errors import BuilderError
from codex_plugin_scanner.guard.extension_builder.models import Metadata


class NativeDiscoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "source.json"
        self.raw = b'{"schemaVersion":"guard.cli-surface.v1","commands":[{"path":["read"]}]}\r\n'
        self.path.write_bytes(self.raw)
        self.metadata = Metadata(
            "cli",
            "docs-cli",
            "Notes",
            "example",
            "Example",
            "https://docs.example.invalid",
            executable="docs-cli",
        )
        self.baseline = module._discover_python("cli", self.path, self.metadata)

    def test_verified_result_owns_discovery(self) -> None:
        def answer(operation, request):
            self.assertEqual(operation.feature, "extension-cli-discovery-v1")
            payload = request()
            self.assertEqual(base64.b64decode(payload["rawBase64"], validate=True), self.raw)
            self.assertNotIn(str(self.path), str(payload))
            return {"schemaVersion": native._REPLY, "discovery": self.baseline.to_dict()}

        with (
            patch.object(native, "offline_authoring_answer", side_effect=answer),
            patch.object(module, "_discover_python", side_effect=AssertionError("unexpected fallback")),
        ):
            self.assertEqual(module.discover("cli", self.path, self.metadata), self.baseline)

    def test_unselected_uses_compatibility(self) -> None:
        with patch.object(native, "offline_authoring_answer", return_value=None):
            self.assertEqual(module.discover("cli", self.path, self.metadata), self.baseline)

    def test_fresh_mcp_does_not_probe_the_bundled_runtime(self) -> None:
        with patch.object(native, "offline_authoring_answer") as transport:
            self.assertIsNone(native.native_discover("mcp", self.path, None, topic_separator=None))
        transport.assert_not_called()

    def test_invalid_oclif_separator_is_bounded_without_early_refusal(self) -> None:
        # An unsupported direct API separator stays invalid after transport.
        def answer(_operation, request):
            payload = request()
            self.assertEqual(payload["separator"], "invalid")
            self.assertEqual(base64.b64decode(payload["rawBase64"], validate=True), self.raw)
            return {
                "schemaVersion": native._REPLY,
                "error": {"code": "oclif_separator", "message": "Select colon or space for the oclif topic separator."},
            }

        for separator in ("unsupported" * 5000, "\ud800"):
            with (
                self.subTest(separator_size=len(separator)),
                patch.object(native, "offline_authoring_answer", side_effect=answer),
                self.assertRaises(BuilderError) as failed,
            ):
                module.discover("oclif", self.path, self.metadata, topic_separator=separator)
            self.assertEqual(failed.exception.code, "oclif_separator")

    def test_nesting_compatibility_recovers_only_diagnostic_on_original_bytes(self) -> None:
        def answer(_operation, request):
            request()
            return {"schemaVersion": native._REPLY, "compatibility": "parser_nesting_diagnostic_v1"}

        for raw, code in (
            (b"[" * 32 + b"0" + b"]" * 32, "discovery_native"),
            (b"[" * 33 + b"0" + b"]" * 33, "structure_limit"),
            (b"[" * 33 + b"0," + b"]" * 33, "invalid_json"),
        ):
            with (
                self.subTest(code=code),
                patch.object(native, "read_bytes", return_value=raw) as read,
                patch.object(native, "parse_json", wraps=native.parse_json) as diagnostic,
                patch.object(native, "offline_authoring_answer", side_effect=answer),
                patch.object(module, "_discover_python", side_effect=AssertionError("unexpected full fallback")),
                self.assertRaises(BuilderError) as failed,
            ):
                module.discover("cli", self.path, self.metadata)
            self.assertEqual(failed.exception.code, code)
            read.assert_called_once_with(self.path)
            diagnostic.assert_called_once_with(raw)

    def test_help_cannot_request_nesting_diagnostic(self) -> None:
        def answer(_operation, request):
            request()
            return {"schemaVersion": native._REPLY, "compatibility": "parser_nesting_diagnostic_v1"}

        with (
            patch.object(native, "offline_authoring_answer", side_effect=answer),
            patch.object(native, "parse_json") as diagnostic,
            self.assertRaises(BuilderError) as failed,
        ):
            module.discover("help", self.path, self.metadata)
        self.assertEqual(failed.exception.code, "discovery_native")
        diagnostic.assert_not_called()

    def test_request_errors_precede_runtime_selection_and_source_access(self) -> None:
        cases = (
            ("cli", None, None, "missing_metadata"),
            ("snapshot", self.metadata, None, "snapshot_override"),
            ("cli", self.metadata, "colon", "adapter_option"),
        )
        for adapter, metadata, separator, code in cases:
            with (
                self.subTest(adapter=adapter, code=code),
                patch.object(native, "offline_authoring_answer", side_effect=AssertionError("unexpected probe")),
                patch.object(native, "read_bytes", side_effect=AssertionError("unexpected source access")),
                self.assertRaises(BuilderError) as rejected,
            ):
                module.discover(adapter, self.path, metadata, topic_separator=separator)
            self.assertEqual(rejected.exception.code, code)

    def test_unknown_answer_is_not_a_fallback(self) -> None:
        def answer(_operation, request):
            request()
            return {"schemaVersion": native._REPLY, "discovery": self.baseline.to_dict(), "extra": True}

        with (
            patch.object(native, "offline_authoring_answer", side_effect=answer),
            self.assertRaises(BuilderError) as failed,
        ):
            module.discover("cli", self.path, self.metadata)
        self.assertEqual(failed.exception.code, "discovery_native")

    def test_selected_domain_error_is_not_a_fallback(self) -> None:
        def answer(_operation, request):
            request()
            return {
                "schemaVersion": native._REPLY,
                "error": {
                    "code": "cli_surface",
                    "message": "Expected a supported guard.cli-surface.v1 document.",
                },
            }

        with (
            patch.object(native, "offline_authoring_answer", side_effect=answer),
            patch.object(module, "_discover_python", side_effect=AssertionError("unexpected fallback")),
            self.assertRaises(BuilderError) as failed,
        ):
            module.discover("cli", self.path, self.metadata)
        self.assertEqual(
            (failed.exception.code, str(failed.exception), failed.exception.exit_code),
            (
                "cli_surface",
                "Expected a supported guard.cli-surface.v1 document.",
                2,
            ),
        )

    def test_returned_discovery_cannot_claim_other_input(self) -> None:
        self.path.write_bytes(self.raw + b" ")

        def answer(_operation, request):
            request()
            return {"schemaVersion": native._REPLY, "discovery": self.baseline.to_dict()}

        with (
            patch.object(native, "offline_authoring_answer", side_effect=answer),
            self.assertRaises(BuilderError) as failed,
        ):
            module.discover("cli", self.path, self.metadata)
        self.assertEqual(failed.exception.code, "discovery_native")
