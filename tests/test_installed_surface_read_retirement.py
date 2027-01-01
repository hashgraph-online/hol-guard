"""Installed local read views and surface-session HTTP contracts use the selected native runtime."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import urllib.error
import urllib.request
from collections.abc import Mapping
from contextlib import closing
from pathlib import Path
from typing import Any
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from ci.native_daemon_harness import NativeGuardDaemon
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.cli import cloud_status
from codex_plugin_scanner.guard.local_dashboard_session import build_local_dashboard_session_token
from codex_plugin_scanner.guard.native_guard_store import CLOUD_CLI_STATUS_FEATURE
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from codex_plugin_scanner.guard.routes import request_handler
from codex_plugin_scanner.guard.runtime import surface_server as surface
from codex_plugin_scanner.guard.store import GuardStore

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
]
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"
_STAMP = "2026-01-01T00:00:00+00:00"


def _selected_identity(kind: str):
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    assert Path(surface.__file__).resolve().is_relative_to(package)
    wheel = Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        assert (package / "guard/runtime/surface_server.py").read_bytes() == archive.read(
            "codex_plugin_scanner/guard/runtime/surface_server.py"
        )
        assert Path(request_handler.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/guard/routes/request_handler.py"
        )
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    assert not hasattr(surface.GuardSurfaceRuntime, "initialize_client")
    assert not hasattr(surface.GuardSurfaceRuntime, "resume_session")
    for name in ("start_session", "update_operation_status", "mark_operation_outcome"):
        assert not hasattr(surface.GuardSurfaceRuntime, name)
    for name in ("_is_public_static_path", "_dashboard_session_signature", "_decode_dashboard_session_payload"):
        assert not hasattr(request_handler, name)

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    identity, caps = status.identity, status.capabilities
    expected = Path(os.environ["HOL_GUARD_SURFACE_EXPECTED_BINARY"]).resolve()
    assert identity.path.resolve() == expected == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    digest = hashlib.sha256()
    with expected.open("rb") as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    assert digest.hexdigest() == identity.sha256
    assert "guard-store-v1" in caps.features
    runtime_name = "hol-guard-runtime.exe" if sys.platform == "win32" else "hol-guard-runtime"
    candidate = (package / "_native" / runtime_name).resolve()
    if kind == "current":
        assert expected == candidate
        assert status.manifest and identity.sha256 == status.manifest.runtime_sha256 == bundled["runtime_sha256"]
        assert caps.build_sha == status.manifest.source_sha == bundled["source_sha"]
    else:
        assert kind == "previous" and expected != candidate
        assert caps.build_sha == _PREVIOUS_SOURCE
        manifest, _ = _manifest_for_bundled_identity(identity, expected_package_version="3.62.0")
        assert manifest and manifest.source_sha == _PREVIOUS_SOURCE and manifest.runtime_sha256 == identity.sha256
        platform = {
            "linux": ("x86_64-unknown-linux-musl", "manylinux_2_17_x86_64", "x86_64-linux"),
            "darwin": ("aarch64-apple-darwin", "macosx_11_0_arm64", "aarch64-macos"),
            "win32": ("x86_64-pc-windows-msvc", "win_amd64", "x86_64-windows"),
        }
        assert (manifest.target, manifest.platform_tag, caps.target) == platform[sys.platform]
    return identity.path.resolve(), identity.sha256, caps.build_sha


def test_installed_inventory_contract_projection_current_or_prior(
    monkeypatch: pytest.MonkeyPatch, _native_context_home: Path
) -> None:
    from tests.inventory_contract_projection_installed_support import assert_installed_inventory_contract_projection

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    assert_installed_inventory_contract_projection(_native_context_home, monkeypatch, kind)
    assert _selected_identity(kind) == selected


def _read(
    daemon: NativeGuardDaemon,
    path: str,
    payload: dict[str, object] | None = None,
    *,
    authenticated=True,
    dashboard_token: str | None = None,
):
    headers = {"Content-Type": "application/json"}
    if dashboard_token is not None:
        headers["X-Guard-Dashboard-Session"] = dashboard_token
    elif authenticated:
        headers["X-Guard-Token"] = daemon.auth_token
    request = urllib.request.Request(
        daemon.base_url + path,
        data=json.dumps(payload).encode("utf-8") if payload is not None else None,
        headers=headers,
        method="GET" if payload is None else "POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read())


def test_installed_cisco_security_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.scanner_cisco_security_installed_support import assert_installed_cisco_security

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    assert_installed_cisco_security(
        kind, tmp_path, monkeypatch, Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"]), selected[0]
    )
    assert _selected_identity(kind) == selected


def test_installed_scanner_categories_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.scanner_category_installed_support import assert_installed_categories

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    assert_installed_categories(
        kind, tmp_path, monkeypatch, Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"]), selected[0]
    )
    assert _selected_identity(kind) == selected


def test_installed_mcp_manifest_trust_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.scanner_mcp_manifest_trust_installed_support import assert_installed_mcp_manifest_trust

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    assert_installed_mcp_manifest_trust(
        kind, tmp_path, monkeypatch, Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"]), selected[0]
    )
    assert _selected_identity(kind) == selected


def test_installed_plugin_release_evidence_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.test_native_plugin_release_evidence import _assert_installed_plugin_release_evidence

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    _assert_installed_plugin_release_evidence(tmp_path, monkeypatch, kind=kind, selected=selected)
    assert _selected_identity(kind) == selected


def test_installed_codex_hygiene_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.scanner_best_practices_category_installed_support import assert_installed_best_practices
    from tests.scanner_operational_security_category_installed_support import assert_installed_operational

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    wheel = Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])
    assert_installed_best_practices(kind, tmp_path, monkeypatch, wheel, selected[0])
    assert_installed_operational(kind, tmp_path, monkeypatch, wheel, selected[0])
    assert _selected_identity(kind) == selected


def test_installed_scanner_score_decision_current_or_prior(monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.scanner_score_decision_installed_support import assert_installed_score_decision

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    assert_installed_score_decision(
        kind, monkeypatch, Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"]), selected[0]
    )
    assert _selected_identity(kind) == selected


def test_installed_agent_plugins_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.scanner_agent_plugins_installed_support import assert_installed_agent_plugins

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    assert_installed_agent_plugins(
        kind, tmp_path, monkeypatch, Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"]), selected[0]
    )
    assert _selected_identity(kind) == selected


def _state(store: GuardStore):
    with closing(sqlite3.connect(store.path)) as connection:
        connection.execute("pragma query_only=ON")
        return tuple(
            tuple(connection.execute(f"select * from {table} order by {key}").fetchall())
            for table, key in (
                ("guard_sessions", "session_id"),
                ("guard_operations", "operation_id"),
                ("guard_client_attachments", "client_id"),
            )
        )


def test_installed_workspace_fix_verification_uses_current_transaction_or_pinned_prior(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.workspace_fix_installed_support import assert_installed_workspace_fix_verification

    assert_installed_workspace_fix_verification(tmp_path, monkeypatch, _selected_identity)


def test_installed_surface_reads_match_legacy_without_switching_runtime(tmp_path: Path) -> None:
    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    store = GuardStore(tmp_path / "surface-guard")
    session_id = "surface-session"
    workspace = str(tmp_path / "r\u00e9play-\u03b2")
    session = store.upsert_guard_session(
        session_id=session_id,
        harness="codex",
        surface="cli",
        status="active",
        client_name="old adapter",
        client_title=None,
        client_version="2.2.0",
        workspace=workspace,
        capabilities=["approvals"],
        now=_STAMP,
    )
    operation = store.upsert_guard_operation(
        operation_id="surface-op",
        session_id=session_id,
        harness="codex",
        operation_type="run",
        status="started",
        approval_request_ids=[],
        resume_token=None,
        metadata={"title": "r\u00e9sum\u00e9"},
        now=_STAMP,
    )
    with store._connect() as connection:
        for client_id, stamp in (("live", "2999-01-01T00:00:00+00:00"), ("expired", "2000-01-01T00:00:00+00:00")):
            connection.execute(
                "insert into guard_client_attachments (client_id, surface, session_id, metadata_json, lease_id, "
                "lease_expires_at, attached_at, last_seen_at) values (?, 'cli', ?, '{}', ?, ?, ?, ?)",
                (client_id, session_id, "synthetic-" + client_id, stamp, _STAMP, stamp),
            )
    # Exact previously shipped Python method's three public reads, on actual SQLite.
    legacy = {
        "session": store.get_guard_session(session_id),
        "attachments": store.list_guard_client_attachments(session_id=session_id),
        "operations": store.list_guard_operations(session_id=session_id),
    }
    assert legacy["session"] == session and legacy["operations"] == [operation]
    assert [row["client_id"] for row in legacy["attachments"]] == ["live"]
    before = _state(store)
    daemon = NativeGuardDaemon(store, host="127.0.0.1", port=0)
    try:
        daemon.start()
        assert daemon._process is not None and Path(daemon._process.args[0]).resolve() == selected[0]
        initialize = {
            "client_name": "old adapter",
            "client_title": "Legacy",
            "version": "2.2.0",
            "surface": "cli",
            "capabilities": ["approvals"],
            "supported_protocol_versions": ["1.0"],
        }
        handshake = _read(daemon, "/v1/initialize", initialize)
        assert handshake["protocol_version"] == "1.1"
        assert handshake["protocol"]["negotiated_version"] == "1.1"
        assert handshake["sessions"] == [session]
        assert handshake["client"] == {
            key: value for key, value in initialize.items() if key != "supported_protocol_versions"
        }
        assert {"initialize", "session/resume", "session/list"} <= set(handshake["server_capabilities"]["methods"])
        assert "sessions" not in _read(daemon, "/v1/initialize", initialize, authenticated=False)
        with pytest.raises(urllib.error.HTTPError) as error:
            _read(daemon, "/v1/initialize", {**initialize, "supported_protocol_versions": ["99.0"]})
        assert error.value.code == 400 and json.loads(error.value.read()) == {"error": "unsupported_protocol_version"}
        assert _read(daemon, f"/v1/sessions/{session_id}/resume") == legacy
        with pytest.raises(urllib.error.HTTPError) as error:
            _read(daemon, "/v1/sessions/not-present/resume")
        assert error.value.code == 404 and json.loads(error.value.read()) == {"error": "not_found"}
    finally:
        daemon.stop()
    assert _state(store) == before
    assert _selected_identity(kind) == selected


def _lifecycle_contract(store: GuardStore, daemon: NativeGuardDaemon, workspace: str) -> None:
    token = build_local_dashboard_session_token(auth_token=daemon.auth_token, surface="approval-center")
    prefix, payload, signature = token.split(".")
    tampered = f"{prefix}.{payload}.{'B' if signature[0] == 'A' else 'A'}{signature[1:]}"
    session_payload = {
        "harness": "codex",
        "surface": "cli",
        "client_name": "synthetic adapter",
        "workspace": workspace,
        "capabilities": ["approvals"],
    }
    before = _state(store)
    for invalid in (tampered, build_local_dashboard_session_token(auth_token="wrong-key", surface="approval-center")):
        with pytest.raises(urllib.error.HTTPError) as error:
            _read(daemon, "/v1/sessions/start", session_payload, dashboard_token=invalid)
        assert error.value.code == 401
    assert _state(store) == before

    session = _read(daemon, "/v1/sessions/start", session_payload, dashboard_token=token)
    assert all(session[key] == value for key, value in session_payload.items())
    assert session["status"] == "active"
    assert store.get_guard_session(session["session_id"]) == session
    operation = _read(
        daemon,
        "/v1/operations/start",
        {
            "session_id": session["session_id"],
            "operation_type": "run",
            "harness": "codex",
            "metadata": {"note": "r\u00e9sum\u00e9"},
        },
    )
    assert operation["status"] == "started"
    operation_id = operation["operation_id"]
    route = f"/v1/operations/{operation_id}/status"
    waiting = _read(
        daemon, route, {"status": "waiting_on_approval", "approval_request_ids": ["request-a", "request-b"]}
    )["operation"]
    assert waiting["status"] == "waiting_on_approval" and len(waiting["resume_token"]) == 32
    assert waiting["approval_request_ids"] == ["request-a", "request-b"]
    completed = _read(daemon, route, {"status": "completed"}, dashboard_token=token)["operation"]
    assert completed["status"] == "completed"
    assert completed["resume_token"] == waiting["resume_token"]
    assert completed["approval_request_ids"] == waiting["approval_request_ids"]
    assert completed["metadata"] == waiting["metadata"] == operation["metadata"] == {"note": "r\u00e9sum\u00e9"}
    assert store.get_guard_operation(operation_id) == completed
    after_complete = _state(store)
    with pytest.raises(urllib.error.HTTPError) as error:
        _read(daemon, "/v1/operations/not-present/status", {"status": "completed"})
    assert error.value.code == 400 and json.loads(error.value.read()) == {
        "error": "Unknown guard operation: not-present"
    }
    with pytest.raises(urllib.error.HTTPError) as error:
        _read(daemon, route, {"status": "started"}, dashboard_token=tampered)
    assert error.value.code == 401
    assert _state(store) == after_complete
    with closing(sqlite3.connect(store.path)) as connection:
        event_rows = connection.execute(
            "select event_name, payload_json from guard_events where event_name in "
            "('session/started','operation/started','operation/waitingApproval','operation/completed') "
            "order by event_id"
        ).fetchall()
    assert [(name, json.loads(payload)) for name, payload in event_rows] == [
        ("session/started", {"session": session}),
        ("operation/started", {"operation": operation}),
        ("operation/waitingApproval", {"operation": waiting}),
        ("operation/completed", {"operation": completed}),
    ]


def _dashboard_contract(daemon: NativeGuardDaemon) -> None:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    with urllib.request.urlopen(daemon.base_url + "/settings", timeout=10) as response:
        body = response.read()
        assert response.status == 200
        assert response.headers["Content-Security-Policy"] == (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        assert response.headers["Referrer-Policy"] == "no-referrer"
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert daemon.auth_token.encode() not in body and b"guard-token" not in body
    asset = "assets/guard-dashboard.js"
    # A cross-site static tag does not need a dashboard session or auth token.
    with urllib.request.urlopen(daemon.base_url + "/" + asset, timeout=10) as response:
        assert response.status == 200 and response.headers["Cache-Control"] == "no-store, max-age=0"
        assert response.read() == (package / "guard/daemon/static" / asset).read_bytes()


def test_installed_consumer_artifact_persistence_current_or_prior(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.consumer_artifact_persistence_installed_support import assert_installed_consumer_persistence

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    assert_installed_consumer_persistence(tmp_path, monkeypatch, kind)
    assert _selected_identity(kind) == selected


def test_installed_surface_writes_and_dashboard_use_selected_runtime(tmp_path: Path) -> None:
    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    store = GuardStore(tmp_path / "surface-write-guard")
    daemon = NativeGuardDaemon(store, host="127.0.0.1", port=0)
    try:
        daemon.start()
        assert daemon._process is not None and Path(daemon._process.args[0]).resolve() == selected[0]
        _dashboard_contract(daemon)
        _lifecycle_contract(store, daemon, str(tmp_path / "r\u00e9play"))
    finally:
        daemon.stop()
    assert _selected_identity(kind) == selected


def _sync_state(store: GuardStore) -> tuple[tuple[object, ...], ...]:
    with closing(sqlite3.connect(store.path)) as connection:
        connection.execute("pragma query_only=ON")
        return tuple(connection.execute("select * from sync_state order by state_key").fetchall())


def test_installed_cloud_cli_status_selects_one_current_snapshot_or_prior_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert Path(cloud_status.__file__).resolve().is_relative_to(package)
    with ZipFile(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"]) as archive:
        assert Path(cloud_status.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/guard/cli/cloud_status.py"
        )
    status = native_runtime_status()
    assert status.capabilities is not None
    assert (CLOUD_CLI_STATUS_FEATURE in status.capabilities.features) == (kind == "current")

    guard_home = tmp_path / "cloud-guard"
    store = GuardStore(guard_home)
    store.set_fleet_posture_reporting(enabled=False, now=_STAMP)
    store.request_full_fleet_inventory(source="fixture", now=_STAMP)
    store.commit_fleet_posture_sent(
        next_state={
            "sentAt": _STAMP,
            "mode": "full",
            "inventoryDigest": "example",
            "inventoryItemsTracked": 1,
            "payloadBytes": 42,
            "items": {"fixture": "do-not-project"},
            "tools": {"pi": True, "codex": "protected"},
            "summary": {"client": {"version": "3.62.0"}, "policy": {"status": "active", "appliedBundleVersion": 7}},
        },
        advanced_inventory=False,
        now=_STAMP,
    )
    store.set_sync_payload("sync_summary", {"synced_at": _STAMP, "private": "do-not-project"}, _STAMP)
    before = _sync_state(store)
    calls: list[tuple[str, dict[str, object]]] = []
    real_call = store._native_store_call

    def observe(method: str, args: Mapping[str, object], **kwargs: Any) -> Any:
        calls.append((method, dict(args)))
        return real_call(method, args, **kwargs)

    with monkeypatch.context() as patches:
        patches.setattr(store, "_native_store_call", observe)
        payload = cloud_status.build_cloud_status_payload(store, guard_config=None, now=_STAMP, fetch_cloud=False)
    if kind == "current":
        assert calls == [("cloud_cli_status", {"managed": False, "generated_at": _STAMP})]
    else:
        assert calls == [
            ("fleet_posture_state", {"status_projection": True}),
            ("cloud_status_rows", {}),
        ]
    assert payload == {
        "generated_at": _STAMP,
        "last_sync_at": _STAMP,
        "fleet_posture": {
            "reporting": "minimal",
            "managed": False,
            "opt_out_ignored": False,
            "full_inventory_requested": True,
            "last_sent": {
                "sent_at": _STAMP,
                "inventory_mode": "full",
                "inventory_digest": "example",
                "inventory_items_tracked": 1,
                "payload_bytes": 42,
                "client_version": "3.62.0",
                "tools": {"codex": "protected", "pi": "True"},
                "policy_status": "active",
                "policy_bundle_version": 7,
            },
        },
    }
    assert "do-not-project" not in cloud_status.render_cloud_status_text(payload)
    assert _sync_state(store) == before
    args = [
        "guard",
        "cloud",
        "status",
        "--offline",
        "--home",
        str(tmp_path / "home"),
        "--guard-home",
        str(guard_home),
        "--workspace",
        str(tmp_path / "workspace"),
    ]
    assert main([*args, "--json"]) == 0
    installed = json.loads(capsys.readouterr().out)
    assert installed["last_sync_at"] == payload["last_sync_at"]
    assert installed["fleet_posture"] == payload["fleet_posture"]
    assert "cloud_sees" not in installed and "do-not-project" not in json.dumps(installed)
    assert main(args) == 0
    assert capsys.readouterr().out.rstrip("\n") == cloud_status.render_cloud_status_text(payload)
    assert _sync_state(store) == before
    assert _selected_identity(kind) == selected


def test_installed_workspace_assessment_summary_current_or_prior(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.workspace_assessment_sync_installed_support import assert_installed_assessment_summary

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    assert_installed_assessment_summary(tmp_path, monkeypatch, kind, selected)
    assert _selected_identity(kind) == selected


def test_installed_scanner_rule_guidance_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.scanner_rule_guidance_installed_support import assert_installed_guidance

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    assert_installed_guidance(
        kind, tmp_path, monkeypatch, Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"]), selected[0]
    )
    assert _selected_identity(kind) == selected
