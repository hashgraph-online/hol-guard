"""Installed initialization and session resume use the selected native daemon."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from zipfile import ZipFile

import codex_plugin_scanner
import pytest
from ci.native_daemon_harness import NativeGuardDaemon
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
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
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    assert not hasattr(surface.GuardSurfaceRuntime, "initialize_client")
    assert not hasattr(surface.GuardSurfaceRuntime, "resume_session")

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


def _read(daemon: NativeGuardDaemon, path: str, payload: dict[str, object] | None = None, *, authenticated=True):
    headers = {"Content-Type": "application/json"}
    if authenticated:
        headers["X-Guard-Token"] = daemon.auth_token
    request = urllib.request.Request(
        daemon.base_url + path,
        data=json.dumps(payload).encode("utf-8") if payload is not None else None,
        headers=headers,
        method="GET" if payload is None else "POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read())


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
    from collections.abc import Mapping
    from typing import Any

    from codex_plugin_scanner.guard import native_runner_authority as runner
    from codex_plugin_scanner.guard import workspace_assessment_fix_proposals as fixes
    from tests.workspace_fix_support import FINDING_ID, KEYS, T0, assess, finding, seeded_store

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert Path(fixes.__file__).resolve().is_relative_to(package)
    with ZipFile(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"]) as archive:
        assert Path(fixes.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/guard/workspace_assessment_fix_proposals.py"
        )
    status = native_runtime_status()
    assert status.capabilities is not None
    assert (fixes._VERIFY_STORE_FEATURE in status.capabilities.features) == (kind == "current")
    assert fixes._native_verification_available() == (kind == "current")

    root = tmp_path / "worktree"
    root.mkdir()
    store = seeded_store(tmp_path, root)
    source_run = assess(store, snapshot="before", at=T0 + 100, findings=[finding()])
    # Seed an already applied proposal through the real prior/current store
    # methods. This fixture isolates verification from platform-specific
    # file replacement; the prepare/apply integration tests retain that check.
    run = store._native_store_call(
        "latest_workspace_assessment_run",
        {"codebase_key": KEYS.codebase_key, "worktree_key": KEYS.worktree_key},
    )
    assert run["run_id"] == source_run
    [proposal] = fixes._store_prepared(
        store,
        KEYS,
        FINDING_ID,
        run,
        [
            {
                "manifest_path": "package.json",
                "base_sha256": "b" * 64,
                "new_sha256": "n" * 64,
                "diff": "synthetic diff",
                "edits": [
                    {
                        "section": "dependencies",
                        "start": 1,
                        "end": 2,
                        "from_spec": "1.2.0",
                        "to_spec": "1.2.9",
                    }
                ],
            }
        ],
        {
            "ecosystem": "npm",
            "package_name": "minimist",
            "fix_version": "1.2.9",
            "advisory_ids": ["GHSA-demo-0001"],
            "rule_ids": ["known-malicious"],
        },
        now_ms=T0 + 200,
    )
    proposal_id = str(proposal["proposal_id"])
    fixes._set_state(store, proposal_id, "applied", now_ms=T0 + 300, applied=True)

    store_calls: list[str] = []
    authority_calls: list[str] = []
    real_store = store._native_store_call
    real_authority = runner.native_runner_authority

    def observe_store(method: str, args: Mapping[str, object], **kwargs: Any) -> Any:
        store_calls.append(method)
        return real_store(method, args, **kwargs)

    def observe_authority(operation: str, args: Mapping[str, Any], **kwargs: Any) -> Any:
        authority_calls.append(operation)
        return real_authority(operation, args, **kwargs)

    def verify(now: int, state: str, run_id: str | None) -> None:
        store_calls.clear()
        authority_calls.clear()
        with monkeypatch.context() as patches:
            patches.setattr(store, "_native_store_call", observe_store)
            patches.setattr(runner, "native_runner_authority", observe_authority)
            fixes.verify_proposals(store, KEYS, now_ms=now)
        if kind == "current":
            assert store_calls == ["workspace_fix_verification_pending", "verify_workspace_fix_proposals"]
            assert authority_calls == []
        else:
            assert store_calls == [
                "latest_workspace_assessment_run",
                "list_workspace_fix_proposals_to_verify",
                "settle_workspace_fix_proposals",
            ]
            assert authority_calls == ["workspace_fix_verify"]
        [listed] = fixes.list_proposals(store, KEYS, now_ms=now)
        assert listed["proposal_id"] == proposal_id and listed["state"] == state
        assert listed["verification_run_id"] == run_id
        assert listed["verified_at_ms"] == (now if run_id is not None else None)
        assert listed["diff"] is None

    assess(
        store,
        snapshot="partial",
        at=T0 + 400,
        findings=[],
        coverage={"detectors": {"supply_chain": "incomplete"}, "reasons": ["supply_chain_incomplete"]},
    )
    verify(T0 + 500, "applied", None)
    still = assess(store, snapshot="still", at=T0 + 600, findings=[finding()])
    verify(T0 + 700, "still_present", still)
    fixed = assess(store, snapshot="fixed", at=T0 + 800, findings=[])
    verify(T0 + 900, "verified_fixed", fixed)
    store_calls.clear()
    authority_calls.clear()
    with monkeypatch.context() as patches:
        patches.setattr(store, "_native_store_call", observe_store)
        patches.setattr(runner, "native_runner_authority", observe_authority)
        fixes.verify_proposals(store, KEYS, now_ms=T0 + 1_000)
    assert authority_calls == []
    if kind == "current":
        assert store_calls == ["workspace_fix_verification_pending", "latest_workspace_assessment_run"]
    else:
        assert store_calls == ["latest_workspace_assessment_run", "list_workspace_fix_proposals_to_verify"]
    assert _selected_identity(kind) == selected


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
