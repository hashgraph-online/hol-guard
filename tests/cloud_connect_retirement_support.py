"""Exact legacy Cloud connect read contract, exercised through native HTTP."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

from ci.guard_daemon_harness import GuardDaemonServer
from codex_plugin_scanner.guard.cloud_control import server_control_connect_state as state
from codex_plugin_scanner.guard.local_dashboard_session import build_local_dashboard_session_token
from codex_plugin_scanner.guard.store import GuardStore

_IDLE: dict[str, object] = {
    "state": "idle",
    "title": "Connect Guard Cloud to publish insights",
    "detail": (
        "Local Guard remains available. Connect Guard Cloud here so the daemon can publish "
        "a public share link with preview image support."
    ),
    "action_label": "Connect Guard Cloud",
    "connect_url": "https://hol.org/guard/connect",
    "authorize_url": None,
    "browser_opened": None,
    "request_id": None,
    "poll_after_ms": None,
    "purpose": "insights_share",
}


def _read(daemon: GuardDaemonServer) -> dict[str, object]:
    token = build_local_dashboard_session_token(auth_token=daemon.auth_token, surface="approval-center")
    request = urllib.request.Request(
        f"http://127.0.0.1:{daemon.port}/v1/cloud/connect",
        method="GET",
        headers={"Origin": "https://hol.org", "X-Guard-Dashboard-Session": token},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        assert response.status == 200
        result = json.loads(response.read())
    assert isinstance(result, dict)
    return result


def _expected(flow: dict[str, object]) -> dict[str, object]:
    return {"connect_required": True, "connect_flow": flow, "dashboard_url": "https://hol.org/guard"}


def assert_native_cloud_connect_views(
    store: GuardStore,
    *,
    network_enrollment: bool,
    expected_runtime: Path | None = None,
    wait_for_warm_up: bool = False,
) -> None:
    # Fresh unpaired local store, no actual OAuth or browser operation.
    daemon = GuardDaemonServer(store, host="127.0.0.1", port=0)
    daemon.start()
    try:
        if expected_runtime is not None:
            process = daemon._daemon._process
            assert process is not None and Path(process.args[0]).resolve() == expected_runtime
        if wait_for_warm_up:
            assert daemon.wait_for_hook_worker()
        server = daemon._server
        assert _read(daemon) == _expected(_IDLE)
        failed: dict[str, object] = {"state": "failed", "request_id": "cloud-failed"}
        state._set_guard_cloud_connect_state(server, failed)
        package: dict[str, object] = {
            "state": "starting",
            "request_id": "shared-connect-request",
            "authorize_url": None,
            "browser_opened": False,
        }
        state._set_package_firewall_connect_state(server, package)
        assert _read(daemon) == _expected(
            {
                **_IDLE,
                **package,
                "title": "Finish Guard Cloud sign-in in your browser",
                "detail": "HOL Guard is opening the secure sign-in flow in your browser.",
                "poll_after_ms": 1500,
            }
        )
        state._set_package_firewall_connect_state(server, None)
        assert _read(daemon) == _expected(
            {
                **_IDLE,
                **failed,
                "title": "Guard Cloud sign-in needs attention",
                "poll_after_ms": None,
            }
        )
        running: dict[str, object] = {
            "state": "running",
            "request_id": "cloud-running",
            "authorize_url": "https://hol.org/mock-authorize",
            "browser_opened": False,
        }
        state._set_guard_cloud_connect_state(server, running)
        assert _read(daemon) == _expected(
            {
                **_IDLE,
                **running,
                "title": "Finish Guard Cloud sign-in in your browser",
                "detail": (
                    "HOL Guard is waiting for browser approval. Open the sign-in page below if your browser did "
                    "not open automatically."
                ),
                "poll_after_ms": 1500,
            }
        )
        opened: dict[str, object] = {**running, "browser_opened": True}
        state._set_guard_cloud_connect_state(server, opened)
        assert _read(daemon) == _expected(
            {
                **_IDLE,
                **opened,
                "title": "Finish Guard Cloud sign-in in your browser",
                "detail": (
                    "HOL Guard opened the secure sign-in flow in your browser. Finish sign-in there and this modal "
                    "will unlock public sharing automatically."
                ),
                "poll_after_ms": 1500,
            }
        )
        if network_enrollment:
            enrolled: dict[str, object] = {**opened, "purpose": "network_enrollment"}
            state._set_guard_cloud_connect_state(server, enrolled)
            assert _read(daemon) == _expected(
                {
                    **_IDLE,
                    **enrolled,
                    "title": "Finish Guard Cloud sign-in in your browser",
                    "detail": "Choose Clusters in your browser. Registration fees require separate approval.",
                    "poll_after_ms": 1500,
                }
            )
    finally:
        daemon.stop()
