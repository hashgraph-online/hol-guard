"""Prove the installed run renderer selects its bundled offline projector."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import patch

from codex_plugin_scanner.guard import codex_hook_launch_runtime, native_runtime
from codex_plugin_scanner.guard.cli import render
from codex_plugin_scanner.guard.cli import run_presentation_native as native
from codex_plugin_scanner.guard.native_runtime import native_runtime_status


def _payload() -> dict[str, object]:
    return {
        "harness": "fixture-harness",
        "blocked": True,
        "dry_run": True,
        "receipts_recorded": 2,
        "approval_center_url": "https://example.invalid/private-view",
        "rerun_command": "hol-guard run fixture --fixture-args",
        "review_hint": "fixture human hint",
        "artifacts": [
            {
                "artifact_name": "fixture artifact",
                "policy_action": "review",
                "config_path": "/fixture/only-host",
                "changed_fields": ["removed"],
                "risk_summary": "fixture only risk",
            },
            {
                "artifact_name": "fixture artifact",
                "policy_action": "review",
                "config_path": "/fixture/only-host",
                "changed_fields": ["first_seen"],
            },
            {
                "artifact_name": "fixture other artifact",
                "policy_action": "block",
                "changed_fields": ["command"],
                "why_now": "fixture only why",
            },
            {"artifact_name": "fixture invisible artifact", "policy_action": "allow", "changed_fields": ["first_seen"]},
        ],
    }


def main() -> None:
    assert render._RICH_AVAILABLE
    prefix = Path(sys.prefix).resolve()
    assert Path(native.__file__).resolve().is_relative_to(prefix)
    status = native_runtime_status()
    manifest, capability, identity = status.manifest, status.capabilities, status.identity
    assert status.mode == "auto" and status.available and status.compatible
    assert manifest is not None and capability is not None and identity is not None
    bundled = Path(native.__file__).resolve().parents[2] / "_native"
    assert (
        identity.path.resolve()
        == (bundled / ("hol-guard-runtime.exe" if os.name == "nt" else "hol-guard-runtime")).resolve()
    )
    assert identity.sha256 == manifest.runtime_sha256 and capability.build_sha == manifest.source_sha
    assert "guard-run-presentation-v1" in capability.features
    blocked_dry = _payload()
    blocked_live = {**blocked_dry, "dry_run": False}
    refused = {
        "blocked": True,
        "authority_error": "fixture display reason",
        "authority_error_message": "fixture refusal",
        "artifacts": blocked_dry["artifacts"],
    }
    clean_dry = {
        "harness": "fixture-harness",
        "dry_run": True,
        "artifacts": [{"artifact_name": "fixture changed item", "changed": True, "changed_fields": ["unusual_field"]}],
    }
    allowed = {"harness": "fixture-harness", "launched": True, "launch_command": ["fixture-only-command"]}
    # A removed row can pair with a later new row, crossing an unrelated
    # visible row. This is valid display order, not ascending index order.
    original_artifacts = blocked_live["artifacts"]
    assert isinstance(original_artifacts, list)
    paired = {
        **blocked_live,
        "artifacts": [original_artifacts[0], original_artifacts[2], original_artifacts[1]],
    }
    payloads = [blocked_dry, blocked_live, refused, clean_dry, allowed, paired]
    transport = native.native_launcher_call
    observed: list[object] = []
    replies: list[dict[str, object]] = []

    def observe(operation: Mapping[str, object], **kwargs: Any) -> dict[str, object] | None:
        assert kwargs["launcher"].resolve() == identity.path.resolve()
        assert set(operation) == {"op", "payload"} and operation["op"] == "run_presentation"
        wire = operation["payload"]
        assert isinstance(wire, str)
        assert all(key not in wire for key in ("fixture", "/fixture", "example.invalid", "hol-guard run"))
        facts = json.loads(wire)
        assert facts["schema"] == "guard.run-presentation.v1"
        observed.append(facts)
        reply = transport(operation, **kwargs)
        assert isinstance(reply, dict)
        replies.append(reply)
        return reply

    def forbidden(*_args: object, **_kwargs: object) -> Any:
        raise AssertionError("verified native receipt unexpectedly entered legacy run presentation")

    for payload in payloads:
        legacy = io.StringIO()
        with patch.object(render, "native_run_presentation", return_value=None):
            render.emit_guard_payload("run", payload, False, legacy)
        actual = io.StringIO()
        with (
            patch.object(native, "native_launcher_call", observe),
            patch.object(native_runtime, "_run_native_process", forbidden),
            patch.object(codex_hook_launch_runtime, "_exchange", forbidden),
            patch.object(render, "_build_run_steps", forbidden),
            patch.object(render, "_summarize_run_artifacts", forbidden),
        ):
            render.emit_guard_payload("run", payload, False, actual)
        assert actual.getvalue() == legacy.getvalue()
    assert len(observed) == len(payloads)
    paired_rows = replies[-1]["artifacts"]
    assert isinstance(paired_rows, list)
    assert [row["index"] for row in paired_rows] == [2, 1]

    for payload, title, diagnostic in (
        (blocked_live, "Blocked before launch", "fixture human hint"),
        (refused, "Launch refused: inconsistent decision", "fixture refusal"),
    ):
        expected = io.StringIO()
        with patch.object(render, "native_run_presentation", return_value=None):
            render.emit_guard_payload("run", payload, False, expected)
        failures: list[dict[str, object] | Exception | None] = [
            None,
            {},
            OSError("private transport failure"),
            subprocess.TimeoutExpired("fixture", 1),
        ]
        if payload is blocked_live:
            # Corrupt an actual selected native answer, not an invented
            # receipt. Duplicated and missing selectors must both fall back
            # to the unchanged presentation, never partially render.
            valid = replies[1]
            valid_rows = valid["artifacts"]
            assert isinstance(valid_rows, list) and len(valid_rows) == 2
            first, second = valid_rows
            failures.extend(
                [
                    {**valid, "artifacts": [first, first]},
                    {**valid, "artifacts": [{key: value for key, value in first.items() if key != "index"}, second]},
                    {**valid, "artifacts": [{**first, "unexpected": True}, second]},
                ]
            )
        for failure in failures:
            attempted: list[object] = []

            def unavailable(
                operation: Mapping[str, object],
                *,
                _failure: dict[str, object] | Exception | None = failure,
                _attempted: list[object] = attempted,
                **kwargs: Any,
            ) -> dict[str, object] | None:
                assert kwargs["launcher"].resolve() == identity.path.resolve()
                assert set(operation) == {"op", "payload"} and operation["op"] == "run_presentation"
                wire = operation["payload"]
                assert isinstance(wire, str)
                assert all(term not in wire for term in ("fixture", "/fixture", "example.invalid", "hol-guard run"))
                _attempted.append(json.loads(wire))
                if isinstance(_failure, Exception):
                    raise _failure
                return _failure

            output = io.StringIO()
            with patch.object(native, "native_launcher_call", unavailable):
                render.emit_guard_payload("run", payload, False, output)
            text = output.getvalue()
            assert len(attempted) == 1 and text == expected.getvalue()
            assert title in text and diagnostic in text and "private transport failure" not in text

        for failure in (
            RecursionError("private status failure"),
            ValueError("private status failure"),
            TypeError("private status failure"),
        ):
            output = io.StringIO()
            with (
                patch.object(native, "native_runtime_status", side_effect=failure),
                patch.object(native, "native_launcher_call", forbidden),
            ):
                render.emit_guard_payload("run", payload, False, output)
            text = output.getvalue()
            assert text == expected.getvalue()
            assert title in text and diagnostic in text and "private status failure" not in text

        # Cold capability cache never probes; a previous unresolved survivor
        # also refuses the optional pure projection without altering the latch.
        for capability, contained in ((replace(status, available=False, compatible=False), True), (status, False)):
            output = io.StringIO()
            with (
                patch.object(native, "native_runtime_status", return_value=capability) as lookup,
                patch.object(native, "hook_processes_contained", return_value=contained),
                patch.object(native, "native_launcher_call", forbidden),
            ):
                render.emit_guard_payload("run", payload, False, output)
            assert lookup.call_args.kwargs["cached_only"] is True
            assert output.getvalue() == expected.getvalue()


if __name__ == "__main__":
    main()
