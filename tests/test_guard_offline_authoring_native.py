"""Pure mocked checks for the bundled offline authoring transport."""

from __future__ import annotations

import base64
import json
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

from codex_plugin_scanner.guard.catalog_delivery import lifecycle
from codex_plugin_scanner.guard.extension_builder import offline_authoring_native as transport
from codex_plugin_scanner.guard.extension_builder.errors import BuilderError

_OPERATION = transport.OfflineAuthoringOperation(
    feature="offline-authoring-test-v1",
    command="offline-authoring-test",
    request_bytes=128,
    reply_bytes=256,
    failure_code="offline_native",
    failure_message="Offline helper failed.",
    limit_code="offline_limit",
    limit_message="Offline request exceeds its byte limit.",
)


class NativeAuthoringTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.package = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.executable = self.package / "private-verified"
        manifest = {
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
            "features": [_OPERATION.feature],
        }
        stack.enter_context(patch.object(transport, "_NATIVE_PACKAGE", self.package))
        self.verify = stack.enter_context(
            patch.object(
                lifecycle,
                "verified_packaged_runtime",
                return_value=nullcontext((manifest, self.executable)),
            )
        )
        self.spawn = stack.enter_context(patch.object(transport, "_run_native_process"))

    def mark_bundled(self) -> None:
        (self.package / transport._MANIFEST_NAME).touch()

    def test_request_factory_stays_lazy_outside_verified_supported_runtime(self) -> None:
        request = Mock(side_effect=AssertionError("request was selected"))
        self.assertIsNone(transport.offline_authoring_answer(_OPERATION, request))
        self.verify.assert_not_called()
        self.spawn.assert_not_called()
        self.mark_bundled()
        self.spawn.return_value = json.dumps({**self.capabilities, "features": []})
        self.assertIsNone(transport.offline_authoring_answer(_OPERATION, request))
        self.assertEqual(self.spawn.call_count, 1)
        request.assert_not_called()

    def test_verified_selection_preserves_opaque_bytes_and_separates_bounds(self) -> None:
        self.mark_bundled()
        source = "Usage: fixture [é]\r\n".encode()
        request = Mock(return_value={"fixture": base64.b64encode(source).decode("ascii")})
        self.spawn.side_effect = [json.dumps(self.capabilities), '{"rendered":"ok"}']
        self.assertEqual(transport.offline_authoring_answer(_OPERATION, request), {"rendered": "ok"})
        request.assert_called_once_with()
        probe, action = self.spawn.call_args_list
        self.assertEqual(probe.args, (self.executable, ("capabilities", "--json")))
        self.assertEqual(action.args, (self.executable, (_OPERATION.command,)))
        self.assertEqual(probe.kwargs["output_limit"], 64 * 1024)
        self.assertEqual(action.kwargs["output_limit"], _OPERATION.reply_bytes)
        self.assertIn("bounded_input_deadline", action.kwargs)
        raw = json.loads(action.kwargs["input_text"])
        self.assertEqual(base64.b64decode(raw["fixture"]), source)

    def test_wrong_runtime_build_refuses_without_reading_request(self) -> None:
        self.mark_bundled()
        self.spawn.return_value = json.dumps({**self.capabilities, "build_sha": "b" * 40})
        request = Mock(return_value={"fixture": "benign"})
        with self.assertRaises(BuilderError) as raised:
            transport.offline_authoring_answer(_OPERATION, request)
        self.assertEqual(raised.exception.code, _OPERATION.failure_code)
        request.assert_not_called()

    def test_selected_input_error_does_not_dispatch_or_change_diagnostic(self) -> None:
        self.mark_bundled()
        self.spawn.return_value = json.dumps(self.capabilities)
        read_failure = BuilderError("input_file", "Cannot read the requested regular input file.")
        request = Mock(side_effect=read_failure)
        with self.assertRaises(BuilderError) as raised:
            transport.offline_authoring_answer(_OPERATION, request)
        self.assertIs(raised.exception, read_failure)
        self.assertEqual(self.spawn.call_count, 1)

    def test_encoded_request_bound_precedes_operation_dispatch(self) -> None:
        self.mark_bundled()
        self.spawn.return_value = json.dumps(self.capabilities)
        with self.assertRaises(BuilderError) as raised:
            transport.offline_authoring_answer(_OPERATION, lambda: {"fixture": "é" * 32})
        self.assertEqual(raised.exception.code, _OPERATION.limit_code)
        self.assertEqual(self.spawn.call_count, 1)
