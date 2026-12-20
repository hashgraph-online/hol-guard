"""Prove the installed run renderer selects its bundled offline projector."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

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
    payloads = [blocked_dry, blocked_live, refused, clean_dry, allowed]
    transport = native._run_native_process
    observed: list[object] = []

    def observe(program: Path, args: tuple[str, ...], **kwargs: Any) -> str | None:
        assert program.resolve() == identity.path.resolve() and args == ("guard-run-presentation", "--stdin")
        wire = kwargs["input_text"]
        assert all(key not in wire for key in ("fixture", "/fixture", "example.invalid", "hol-guard run"))
        facts = json.loads(wire)
        assert facts["schema"] == "guard.run-presentation.v1"
        observed.append(facts)
        return transport(program, args, **kwargs)

    def forbidden(*_args: object, **_kwargs: object) -> Any:
        raise AssertionError("verified native receipt unexpectedly entered legacy run presentation")

    for payload in payloads:
        legacy = io.StringIO()
        with patch.object(render, "native_run_presentation", return_value=None):
            render.emit_guard_payload("run", payload, False, legacy)
        actual = io.StringIO()
        with (
            patch.object(native, "_run_native_process", observe),
            patch.object(render, "_build_run_steps", forbidden),
            patch.object(render, "_summarize_run_artifacts", forbidden),
        ):
            render.emit_guard_payload("run", payload, False, actual)
        assert actual.getvalue() == legacy.getvalue()
    assert len(observed) == len(payloads)

    for payload, title, diagnostic in (
        (blocked_live, "Blocked before launch", "fixture human hint"),
        (refused, "Launch refused: inconsistent decision", "fixture refusal"),
    ):
        expected = io.StringIO()
        with patch.object(render, "native_run_presentation", return_value=None):
            render.emit_guard_payload("run", payload, False, expected)
        for failure in (None, "{", OSError("private transport failure"), subprocess.TimeoutExpired("fixture", 1)):
            attempted: list[object] = []

            def unavailable(
                program: Path,
                args: tuple[str, ...],
                *,
                _failure: str | Exception | None = failure,
                _attempted: list[object] = attempted,
                **kwargs: Any,
            ) -> str | None:
                assert program.resolve() == identity.path.resolve() and args == ("guard-run-presentation", "--stdin")
                wire = kwargs["input_text"]
                assert all(term not in wire for term in ("fixture", "/fixture", "example.invalid", "hol-guard run"))
                _attempted.append(json.loads(wire))
                if isinstance(_failure, Exception):
                    raise _failure
                return _failure

            output = io.StringIO()
            with patch.object(native, "_run_native_process", unavailable):
                render.emit_guard_payload("run", payload, False, output)
            text = output.getvalue()
            assert len(attempted) == 1 and text == expected.getvalue()
            assert title in text and diagnostic in text and "private transport failure" not in text


if __name__ == "__main__":
    main()
