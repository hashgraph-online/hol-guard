from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import Mock

import pytest

from ci.guard_daemon_harness import GuardDaemonServer
from codex_plugin_scanner.guard.extension_controls.extension_control_errors import ExtensionControlApiError
from codex_plugin_scanner.guard.native_daemon_client import GuardDaemonRequestError, GuardSurfaceDaemonClient
from codex_plugin_scanner.guard.native_daemon_manage import load_guard_daemon_auth_token
from codex_plugin_scanner.guard.runtime.command_extensions import BUILT_IN_COMMAND_EXTENSION_REGISTRY
from codex_plugin_scanner.guard.runtime.extension_control_authority import (
    AuthorityHealth,
    ExtensionControlAuthorityView,
)
from codex_plugin_scanner.guard.store import GuardStore
from tests.test_guard_extension_control_api import _dashboard_token, _mutation_payload


def test_http_repair_converges_when_store_recovered_after_daemon_cached_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    stale = ExtensionControlAuthorityView(
        AuthorityHealth.RECOVERY_REQUIRED,
        4,
        BUILT_IN_COMMAND_EXTENSION_REGISTRY.catalog_digest,
        (),
    )
    protected = ExtensionControlAuthorityView(
        AuthorityHealth.PROTECTED,
        4,
        BUILT_IN_COMMAND_EXTENSION_REGISTRY.catalog_digest,
        (),
    )
    monkeypatch.setattr(store, "read_extension_control_authority_for_registry", lambda _registry, **_kwargs: stale)
    daemon = GuardDaemonServer(store, host="127.0.0.1", port=0)
    monkeypatch.setattr(store, "read_extension_control_authority_for_registry", lambda _registry, **_kwargs: protected)
    daemon.start()
    try:
        auth_token = load_guard_daemon_auth_token(store.guard_home)
        assert auth_token is not None
        client = GuardSurfaceDaemonClient(f"http://127.0.0.1:{daemon.port}", auth_token)

        # Each request reads the store afresh, so a failure seen at start is
        # not kept: the recovered store is what the daemon serves, and there
        # is nothing left to recover.
        assert client.effective_extension_controls()["health"] == AuthorityHealth.PROTECTED.value
        with pytest.raises(GuardDaemonRequestError, match="authority_not_recoverable"):
            client.recover_extension_control_authority({"session_nonce": "nonce"})
    finally:
        daemon.stop()


def test_http_routes_authenticate_before_reading_sensitive_post_body(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Keep this home unenrolled so the routes still prove how they answer a
    # missing authority; default enrollment has its own daemon tests.
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.extension_control_host.ExtensionControlHost._enroll_authority_by_default",
        lambda _server: None,
    )
    store = GuardStore(tmp_path / "guard-home")
    daemon = GuardDaemonServer(store, host="127.0.0.1", port=0)
    daemon.start()
    connection = http.client.HTTPConnection("127.0.0.1", daemon.port, timeout=2)
    try:
        request = urllib.request.Request(
            f"http://127.0.0.1:{daemon.port}/v1/extension-controls/catalog",
            method="GET",
        )
        with pytest.raises(urllib.error.HTTPError) as unauthorized:
            urllib.request.urlopen(request, timeout=2)
        assert unauthorized.value.code == 401

        auth_token = load_guard_daemon_auth_token(store.guard_home)
        assert auth_token is not None
        authenticated = urllib.request.Request(
            f"http://127.0.0.1:{daemon.port}/v1/extension-controls/catalog",
            method="GET",
            headers={"X-Guard-Dashboard-Session": _dashboard_token(auth_token)},
        )
        with urllib.request.urlopen(authenticated, timeout=2) as response:
            assert response.status == 200
            assert json.loads(response.read())["catalog_digest"] == (BUILT_IN_COMMAND_EXTENSION_REGISTRY.catalog_digest)

        connection.putrequest("POST", "/v1/extension-controls/apply")
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Content-Length", "1000000")
        connection.endheaders()
        response = connection.getresponse()
        assert response.status == 401
        response.read()
        connection.close()
        connection = http.client.HTTPConnection("127.0.0.1", daemon.port, timeout=2)
        connection.putrequest("POST", "/v1/extension-controls/apply")
        connection.putheader("X-Guard-Token", auth_token)
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Content-Length", "1000001")
        connection.endheaders()
        response = connection.getresponse()
        client = GuardSurfaceDaemonClient(f"http://127.0.0.1:{daemon.port}", auth_token)
        refreshed = client.refresh_extension_controls()
        assert refreshed["health"] == "unenrolled"
        with pytest.raises(GuardDaemonRequestError) as not_recoverable:
            client.recover_extension_control_authority({"session_nonce": "nonce"})
        assert not_recoverable.value.status == 409
        assert not_recoverable.value.code == "authority_not_recoverable"
        with pytest.raises(GuardDaemonRequestError) as not_degraded:
            client.acknowledge_degraded_extension_controls({})
        assert not_degraded.value.status == 409
        assert not_degraded.value.code == "authority_not_degraded"
        with pytest.raises(GuardDaemonRequestError) as unavailable:
            client.preview_extension_controls(_mutation_payload(revision=0))
        assert unavailable.value.status == 423
        assert unavailable.value.code == "authority_unavailable"
        assert unavailable.value.recovery_action == "enroll_or_repair_authority"
        assert response.status == 413
    finally:
        connection.close()
        daemon.stop()


def test_http_inspect_command_uses_authenticated_client_route(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    daemon = GuardDaemonServer(store, host="127.0.0.1", port=0)
    from codex_plugin_scanner.guard.runtime.command_inspection import unavailable_command_inspection

    inspected = unavailable_command_inspection("echo ok")
    inspector = Mock(return_value=inspected)
    daemon._server.extension_control_api.inspect_command = inspector

    def old_worker_body(payload, *, offer):
        from codex_plugin_scanner.guard.runtime.command_inspection_terminal_wire import VERSION

        assert offer == VERSION
        return inspector(payload)

    # Keep the authenticated route test pinned to the same old-worker body.
    daemon._server.extension_control_api.inspect_command_terminal = old_worker_body
    daemon.start()
    try:
        auth_token = load_guard_daemon_auth_token(store.guard_home)
        assert auth_token is not None
        client = GuardSurfaceDaemonClient(f"http://127.0.0.1:{daemon.port}", auth_token)
        payload = {"command": "echo ok", "cwd": str(tmp_path), "home_dir": str(tmp_path)}

        assert client.inspect_command(payload) == inspected
        inspector.assert_called_once_with(payload)
    finally:
        daemon.stop()


def test_http_effective_controls_report_an_unavailable_native_runtime_as_503(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    daemon = GuardDaemonServer(store, host="127.0.0.1", port=0)

    def unavailable(**_kwargs: object) -> dict[str, object]:
        raise ExtensionControlApiError(503, "native_runtime_unavailable")

    monkeypatch.setattr(daemon._server.extension_control_api, "effective", unavailable)
    daemon.start()
    try:
        auth_token = load_guard_daemon_auth_token(store.guard_home)
        assert auth_token is not None
        request = urllib.request.Request(
            f"http://127.0.0.1:{daemon.port}/v1/extension-controls/effective",
            method="GET",
            headers={"X-Guard-Dashboard-Session": _dashboard_token(auth_token)},
        )
        with pytest.raises(urllib.error.HTTPError) as unavailable_error:
            urllib.request.urlopen(request, timeout=2)

        assert unavailable_error.value.code == 503
        assert json.loads(unavailable_error.value.read())["error"] == "native_runtime_unavailable"
    finally:
        daemon.stop()
