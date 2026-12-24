"""Required sealed-wheel parity for the offline Desktop bootstrap display projector."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from unittest.mock import patch

from codex_plugin_scanner.guard import codex_hook_launch_runtime as launch_runtime
from codex_plugin_scanner.guard.cli import commands_dispatch_desktop as desktop
from codex_plugin_scanner.guard.cli import desktop_bootstrap_native as native
from codex_plugin_scanner.guard.native_runtime import NativeRuntimeStatus, native_runtime_status
from codex_plugin_scanner.guard.native_runtime_request_scope import native_status_request_scope

# Independent of native._BUDGET: caller wait is fixed at 150 ms. Allow only
# 50 ms for scheduler wakeup and the tiny compatibility fixture on hosted CI.
_PRESENTATION_BUDGET_SECONDS = 0.15
_SCHEDULING_MARGIN_SECONDS = 0.05
# `(now + budget) - now` can exceed the budget by a rounding error when the
# clock has not ticked in between, which is common on Windows.
_CLOCK_ROUNDING_SECONDS = 1e-6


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


def _within_budget(remaining: float) -> bool:
    return 0 < remaining <= native._BUDGET + _CLOCK_ROUNDING_SECONDS


def _malformed_replies(answer: str) -> list[dict[str, object]]:
    malformed: list[dict[str, object]] = []
    for kind in ("index", "missing-row", "extra-field", "wrong-type", "selection"):
        data = json.loads(answer)
        if kind == "index":
            data["apps"][0]["index"] = 99
        elif kind == "missing-row":
            data["apps"].pop()
        elif kind == "extra-field":
            data["protection"]["unexpected"] = True
        elif kind == "wrong-type":
            data["daemon"]["running"] = 1
        else:
            data["approvals"]["oldestIndex"] = 999
        malformed.append(data)
    return malformed


def _assert_slow_fallback(values: desktop.DesktopProjectionInputs, expected: dict[str, object]) -> None:
    assert native._BUDGET == _PRESENTATION_BUDGET_SECONDS
    entered = threading.Event()
    release = threading.Event()

    def slow(*_args: Any, **_kwargs: Any) -> None:
        entered.set()
        release.wait(2.0)

    with patch.object(native, "native_launcher_call", side_effect=slow) as blocked:
        try:
            start = time.monotonic()
            assert desktop.build_desktop_bootstrap_payload(**values) == expected
            elapsed = time.monotonic() - start
            assert elapsed < _PRESENTATION_BUDGET_SECONDS + _SCHEDULING_MARGIN_SECONDS, elapsed
            assert entered.is_set()
            assert desktop.build_desktop_bootstrap_payload(**values) == expected
            assert blocked.call_count == 1
        finally:
            release.set()
            assert native._PROJECTOR_SLOT.acquire(timeout=3.0)
            native._PROJECTOR_SLOT.release()


def main() -> None:
    # Neither the Windows process cache nor a new capability probe should be
    # needed when the bootstrap already has a verified per-request status.
    with native_status_request_scope():
        _check_installed_projection()


def _check_installed_projection() -> None:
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
    replies: list[str] = []
    transport = native.native_launcher_call
    real_run = launch_runtime.subprocess.run
    diagnostics: list[dict[str, object]] = []

    def observe(operation: Mapping[str, object], *, launcher: Path, deadline: float) -> dict[str, object] | None:
        trace: dict[str, object] = {"stage": "launcher_identity", "remaining_ms": (deadline - time.monotonic()) * 1000}
        diagnostics.append(trace)
        try:
            # We already resolved the exact selected identity against the sealed
            # wheel above. Repeating two filesystem realpath calls inside the
            # presentation deadline adds test-only I/O, particularly on Windows.
            assert launcher == identity.path
            trace["stage"] = "operation"
            assert operation.keys() == {"op", "payload"} and operation["op"] == "desktop_bootstrap_projection"
            assert _within_budget(deadline - time.monotonic())
            trace["stage"] = "wire"
            wire = operation["payload"]
            assert isinstance(wire, str)
            assert all(mark not in wire for mark in ("fixture", "example.invalid", "2001-01-01", "T12:", "https"))
            parsed = json.loads(wire)
            assert parsed["schema"] == "guard.desktop-bootstrap-projection.v1"
            observed.append(parsed)

            def run_observed(*args: Any, **kwargs: Any) -> Any:
                began = time.monotonic()
                trace["stage"] = "subprocess"
                trace["subprocess_timeout_ms"] = kwargs["timeout"] * 1000
                try:
                    result = real_run(*args, **kwargs)
                    trace["returncode"] = result.returncode
                    trace["stdout_bytes"] = len(result.stdout)
                    trace["stderr_bytes"] = len(result.stderr)
                    return result
                except (OSError, subprocess.TimeoutExpired) as exc:
                    trace["subprocess_error"] = type(exc).__name__
                    raise
                finally:
                    trace["subprocess_elapsed_ms"] = (time.monotonic() - began) * 1000

            trace["stage"] = "transport"
            with patch.object(launch_runtime.subprocess, "run", run_observed):
                answer = transport(operation, launcher=launcher, deadline=deadline)
            trace["stage"] = "transport_return"
            trace["answer_present"] = answer is not None
            trace["remaining_ms"] = (deadline - time.monotonic()) * 1000
            assert answer is not None
            replies.append(json.dumps(answer))
            trace["stage"] = "reply"
            return answer
        except AssertionError:
            # Surface the worker's exact failed check in the main thread.
            # Do not let an uncaught thread traceback disappear at process exit.
            trace["observer_assertion"] = True
            return None

    def forbidden(**_kwargs: object) -> dict[str, object]:
        # This path is already a hard test failure. Wait only to capture the
        # original worker's diagnostics, not to accept a late projection.
        settled = native._PROJECTOR_SLOT.acquire(timeout=3.0)
        if settled:
            native._PROJECTOR_SLOT.release()
        raise AssertionError(
            f"sealed-wheel projection silently used compatibility output; worker_settled={settled}; "
            f"last_projection={diagnostics[-1] if diagnostics else 'launcher_not_reached'}"
        )

    for values in cases():
        expected = desktop._legacy_desktop_bootstrap_payload(**values)
        diagnostics.clear()
        with (
            patch.object(native, "native_launcher_call", observe),
            patch.object(desktop, "_legacy_desktop_bootstrap_payload", forbidden),
        ):
            assert desktop.build_desktop_bootstrap_payload(**values) == expected
        for response in (None, ["unexpected"], *_malformed_replies(replies[-1])):
            with patch.object(native, "native_launcher_call", return_value=response) as rejected:
                assert desktop.build_desktop_bootstrap_payload(**values) == expected
                rejected.assert_called_once()
    assert len(observed) == len(cases())
    values = cases()[0]
    expected = desktop._legacy_desktop_bootstrap_payload(**values)
    missing = NativeRuntimeStatus(mode="auto", available=False, compatible=False, reason="native_unavailable")
    with (
        patch.object(native, "native_runtime_status", return_value=missing) as lookup,
        patch.object(native, "native_launcher_call") as skipped,
    ):
        assert desktop.build_desktop_bootstrap_payload(**values) == expected
        assert lookup.call_count == 1 and lookup.call_args.kwargs["cached_only"] is True
        skipped.assert_not_called()
    oversized: tuple[desktop.DesktopProjectionInputs, ...] = (
        {**values, "pending_requests": [{}] * 513},
        {**values, "status_payload": {**values["status_payload"], "managed_harnesses": 2**63}},
    )
    for outside in oversized:
        expected_outside = desktop._legacy_desktop_bootstrap_payload(**outside)
        with patch.object(native, "native_launcher_call") as skipped:
            assert desktop.build_desktop_bootstrap_payload(**outside) == expected_outside
            skipped.assert_not_called()
    with (
        patch.object(native, "hook_processes_contained", return_value=False),
        patch.object(native, "native_launcher_call") as skipped,
    ):
        assert desktop.build_desktop_bootstrap_payload(**values) == expected
        skipped.assert_not_called()
    _assert_slow_fallback(values, expected)


if __name__ == "__main__":
    main()
