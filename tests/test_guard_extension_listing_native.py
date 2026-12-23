"""Read-only listing transport tests. No runtime process is launched."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from codex_plugin_scanner.guard.catalog_delivery import lifecycle
from codex_plugin_scanner.guard.extension_builder import listing_cli, listing_native, offline_authoring_native
from codex_plugin_scanner.guard.extension_builder.errors import BuilderError
from codex_plugin_scanner.guard.extension_builder.listing import listing_template
from codex_plugin_scanner.guard.extension_builder.models import Metadata


class NativeListingTests(unittest.TestCase):
    def setUp(self) -> None:
        stack = ExitStack()
        self.addCleanup(stack.close)
        directory = stack.enter_context(tempfile.TemporaryDirectory())
        self.package = Path(directory)
        self.metadata = Metadata("cli", "fixture-tool", "Fixture", "fixture", "Fixture", "")
        self.executable = self.package / "private-verified"
        self.manifest = {
            "protocol_version": 1,
            "package_version": "fixture",
            "source_sha": "a" * 40,
            "target": "x86_64-unknown-linux-gnu",
        }
        self.capabilities = {
            "protocol_version": 1,
            "runtime_version": "fixture",
            "build_sha": "a" * 40,
            "target": "x86_64-linux",
            "rule_digest": "a" * 64,
            "features": [listing_native._FEATURE],
        }
        stack.enter_context(patch.object(offline_authoring_native, "_NATIVE_PACKAGE", self.package))
        self.bound = stack.enter_context(
            patch.object(
                lifecycle,
                "verified_packaged_runtime",
                return_value=nullcontext((self.manifest, self.executable)),
            )
        )
        self.spawn = stack.enter_context(patch.object(offline_authoring_native, "_run_native_process"))

    def mark_bundled(self) -> None:
        # A marker controls presence; authority is represented only by the mocked verifier.
        (self.package / offline_authoring_native._MANIFEST_NAME).touch()

    def test_source_checkout_falls_back_without_probing_any_runtime(self) -> None:
        self.assertIsNone(listing_native.native_listing_template(self.metadata))
        self.bound.assert_not_called()
        self.spawn.assert_not_called()

    def test_verified_older_runtime_is_not_asked_to_run_an_unknown_operation(self) -> None:
        self.mark_bundled()
        self.spawn.return_value = json.dumps({**self.capabilities, "features": []})
        self.assertIsNone(listing_native.native_listing_template(self.metadata))
        self.assertEqual(self.spawn.call_count, 1)
        self.assertEqual(self.spawn.call_args.args, (self.executable, ("capabilities", "--json")))

    def test_cli_uses_verified_template_and_keeps_exact_bytes(self) -> None:
        self.mark_bundled()
        rendered = listing_template(self.metadata)
        self.spawn.side_effect = [json.dumps(self.capabilities), json.dumps({"rendered": rendered})]
        kit = SimpleNamespace(discovery=SimpleNamespace(metadata=self.metadata))
        output = io.StringIO()
        with (
            patch.object(listing_cli, "load_kit", return_value=kit),
            patch.object(listing_cli, "listing_template", side_effect=AssertionError("legacy path selected")),
        ):
            self.assertEqual(listing_cli.main(["synthetic-kit"], output=output), 0)
        self.assertEqual(output.getvalue(), rendered)
        probe, operation = self.spawn.call_args_list
        self.assertEqual(probe.args[0], operation.args[0])
        self.assertEqual(operation.args[1], ("listing-metadata",))
        self.assertEqual(
            json.loads(operation.kwargs["input_text"]),
            {
                "schema": "guard.extension-listing-request.v1",
                "operation": "template",
                "extensionId": "command.fixture-tool",
                "kind": "cli",
                "name": "Fixture",
                "homepage": "",
            },
        )
        self.assertIn("bounded_input_deadline", operation.kwargs)

    def test_selected_failure_never_falls_back(self) -> None:
        self.mark_bundled()
        self.spawn.side_effect = [json.dumps(self.capabilities), None]
        with self.assertRaises(BuilderError) as rejected:
            listing_native.native_listing_template(self.metadata)
        self.assertEqual(rejected.exception.code, "listing_native")

    def test_oversize_is_not_dispatched(self) -> None:
        self.mark_bundled()
        self.spawn.return_value = json.dumps(self.capabilities)
        with self.assertRaises(BuilderError) as rejected:
            listing_native._listing_answer({"name": "A" * 65536})
        self.assertEqual(rejected.exception.code, "listing_limit")
        self.assertEqual(self.spawn.call_count, 1)

    def test_invalid_probe_cannot_select_the_legacy_path(self) -> None:
        self.mark_bundled()
        self.spawn.return_value = json.dumps({**self.capabilities, "build_sha": "b" * 40})
        with self.assertRaises(BuilderError) as rejected:
            listing_native.native_listing_template(self.metadata)
        self.assertEqual(rejected.exception.code, "listing_native")
        self.assertEqual(self.spawn.call_count, 1)
