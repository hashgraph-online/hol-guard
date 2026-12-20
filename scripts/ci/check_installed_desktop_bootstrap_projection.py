"""Required sealed-wheel parity for the offline Desktop bootstrap display projector."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

from codex_plugin_scanner.guard.cli import commands_dispatch_desktop as desktop
from codex_plugin_scanner.guard.cli import desktop_bootstrap_native as native
from codex_plugin_scanner.guard.native_runtime import native_runtime_status


def cases() -> list[desktop.DesktopProjectionInputs]:
    status: dict[str, object] = {
        "runtime_status": "active",
        "managed_harnesses": "1",
        "pending_approvals": "2",
        "cloud_state": "paired_waiting",
        "last_sync_at": "fixture private time",
        "approval_center_url": "https://example.invalid/private-token",
        "harnesses": [
            {"harness": "cursor", "installed": True, "command_available": False, "managed": True, "warning_count": 0},
            {
                "harness": "fixture-private-harness",
                "installed": False,
                "artifact_count": "2",
                "command_available": True,
                "config_path": "/fixture/private",
            },
            {"harness": "hermes", "installed": True, "command_available": True, "managed": False},
        ],
    }
    day = time.strftime("%Y-%m-%d", time.gmtime())
    pending = [
        {
            "request_id": "fixture private id",
            "risk": "review, critical, block",
            "harness": "cursor",
            "scope": "fixture path",
            "created_at": f"{day}T12:11:00Z",
        },
        {
            "id": "fixture second id",
            "risk_level": "ask",
            "harness": "fixture-private-harness",
            "recommended_scope": "fixture private scope",
            "created_at": f"{day}T12:05:00Z",
        },
        {"created_at": f"{day}T10:05:00Z", "command": "fixture private command"},
    ]
    receipts: list[dict[str, object]] = [
        {"id": "fixture private receipt", "decision": "approval then denied", "timestamp": f"{day}T12:13:00Z"},
        {"receipt_id": "fixture allowed", "action": "allow", "created_at": f"{day}T11:13:00Z"},
        {"receipt_id": "fixture review", "policy_decision": "pending", "created_at": "2001-01-01T00:00:00Z"},
    ]
    base: desktop.DesktopProjectionInputs = {
        "status_payload": status,
        "pending_requests": pending,
        "core_version": "fixture private version",
        "receipts": receipts,
        "approval_history": [
            {"resolved_at": f"{day}T13:30:00Z", "status": "resolved"},
            {"resolved_at": f"{day}T14:30:00Z", "status": "pending"},
        ],
    }
    outputs = [base]
    for runtime, managed, cloud in (
        ("offline", 1, "local_only"),
        ("active", 2, "connected"),
        ("active", 0, "fixture unknown cloud"),
        ("active", 1, "paired_active"),
    ):
        outputs.append(
            {
                **base,
                "status_payload": {
                    **status,
                    "runtime_status": runtime,
                    "managed_harnesses": managed,
                    "cloud_state": cloud,
                    "pending_approvals": False,
                },
                "oldest_pending_at": "fixture supplied oldest",
                "resolved_today_count": -1,
                "receipt_summary": {"blocked": "4", "approved": 5, "latest_at": "fixture private latest"},
            }
        )
    outputs.append({**base, "pending_requests": [{}] * 20 + pending, "receipts": [{}] * 20 + receipts})
    outputs.append({**base, "status_payload": {**status, "pending_approvals": 0}})
    return outputs


def main() -> None:
    status = native_runtime_status()
    assert Path(native.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    assert status.mode == "auto" and status.available and status.compatible
    identity, manifest, caps = status.identity, status.manifest, status.capabilities
    assert identity is not None and manifest is not None and caps is not None
    package = Path(native.__file__).resolve().parents[2]
    bundled = package / "_native" / ("hol-guard-runtime.exe" if os.name == "nt" else "hol-guard-runtime")
    assert identity.path.resolve() == bundled.resolve()
    assert identity.sha256 == manifest.runtime_sha256 and caps.build_sha == manifest.source_sha
    assert "desktop-bootstrap-projection-v1" in caps.features
    observed: list[object] = []
    transport = native._run_native_process

    def observe(program: Path, args: tuple[str, ...], **kwargs: Any) -> str | None:
        assert program.resolve() == bundled.resolve() and args == ("desktop-bootstrap-projection", "--stdin")
        assert 0 < kwargs["timeout_seconds"] <= native._BUDGET
        wire = kwargs["input_text"]
        assert all(mark not in wire for mark in ("fixture", "example.invalid", "2001-01-01", "T12:", "https"))
        parsed = json.loads(wire)
        assert parsed["schema"] == "guard.desktop-bootstrap-projection.v1"
        observed.append(parsed)
        return transport(program, args, **kwargs)

    def forbidden(**_kwargs: object) -> dict[str, object]:
        raise AssertionError("sealed-wheel projection silently used compatibility output")

    for values in cases():
        expected = desktop._legacy_desktop_bootstrap_payload(**values)
        with (
            patch.object(native, "_run_native_process", observe),
            patch.object(desktop, "_legacy_desktop_bootstrap_payload", forbidden),
        ):
            assert desktop.build_desktop_bootstrap_payload(**values) == expected
        for response in (None, "{"):
            with patch.object(native, "_run_native_process", return_value=response):
                assert desktop.build_desktop_bootstrap_payload(**values) == expected
    assert len(observed) == len(cases())


if __name__ == "__main__":
    main()
