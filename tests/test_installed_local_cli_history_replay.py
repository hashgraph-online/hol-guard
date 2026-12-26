"""Installed current/prior replay-plan parity with the selected runtime pinned."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sqlite3
import sys
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_guard_store as transport
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from codex_plugin_scanner.guard.runtime import observed_local_clis as replay
from codex_plugin_scanner.guard.store import GuardStore
from tests.guard_review_event_outbox_test_support import _request

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
]
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"


def _selected_identity(kind: str):
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    assert Path(replay.__file__).resolve().is_relative_to(package)
    wheel = Path(os.environ["HOL_GUARD_HISTORY_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        assert (package / "guard/runtime/observed_local_clis.py").read_bytes() == archive.read(
            "codex_plugin_scanner/guard/runtime/observed_local_clis.py"
        )
        assert "codex_plugin_scanner/guard/store_local_cli_rows.py" not in archive.namelist()
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    assert importlib.util.find_spec("codex_plugin_scanner.guard.store_local_cli_rows") is None

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    identity, caps = status.identity, status.capabilities
    expected = Path(os.environ["HOL_GUARD_HISTORY_EXPECTED_BINARY"]).resolve()
    assert identity.path.resolve() == expected == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    with expected.open("rb") as binary:
        assert hashlib.file_digest(binary, "sha256").hexdigest() == identity.sha256
    assert "guard-store-v1" in caps.features
    runtime_name = "hol-guard-runtime.exe" if sys.platform == "win32" else "hol-guard-runtime"
    candidate = (package / "_native" / runtime_name).resolve()
    if kind == "current":
        assert expected == candidate
        assert status.manifest and identity.sha256 == status.manifest.runtime_sha256 == bundled["runtime_sha256"]
        assert caps.build_sha == status.manifest.source_sha == bundled["source_sha"]
        assert replay._HISTORY_FEATURE in caps.features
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
        assert replay._HISTORY_FEATURE not in caps.features
    return identity.path.resolve(), identity.sha256, caps.build_sha


def _seed(store: GuardStore, request_id: str, workspace: str, command: str, last: str, created: str) -> None:
    # Real store first creates a normal approval row and its outbox evidence.
    # Pin the historical test cells exactly, without launching any command.
    request = replace(
        _request(request_id),
        raw_command_text=command,
        workspace=workspace,
        last_seen_at=last or created,
    )
    stored_id = store.add_approval_request(request, created)
    with store._connect() as connection:
        changed = connection.execute(
            """update approval_requests
               set raw_command_text=?, workspace=?, last_seen_at=?, created_at=?
               where request_id=?""",
            (command, workspace, last, created, stored_id),
        ).rowcount
        assert changed == 1
        row = connection.execute(
            "select raw_command_text, workspace, last_seen_at, created_at from approval_requests where request_id=?",
            (stored_id,),
        ).fetchone()
        assert tuple(row) == (command, workspace, last, created)


def _state(store: GuardStore) -> tuple[tuple[tuple[object, ...], ...], ...]:
    queries = (
        "select request_id, raw_command_text, workspace, last_seen_at, created_at "
        "from approval_requests order by request_id",
        "select stream_sequence, payload_hash, binding_status from guard_review_outbox_events order by stream_sequence",
        "select singleton, generation from guard_review_outbox_wake_state",
        "select cli_id, identity_hash from local_cli_observation order by cli_id",
        "select cli_id, identity_hash, state from local_cli_grant order by cli_id",
    )
    with closing(sqlite3.connect(store.path)) as connection:
        connection.execute("pragma query_only=ON")
        return tuple(tuple(connection.execute(query).fetchall()) for query in queries)


def test_installed_local_cli_history_replay_matches_legacy_without_switching_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kind = os.environ["HOL_GUARD_HISTORY_RUNTIME_KIND"]
    original_identity = _selected_identity(kind)
    workspace = tmp_path.resolve() / "r\u00e9play-\u03b2"
    workspace.mkdir()
    store = GuardStore(tmp_path / "history-guard")
    command = "custom status \u03b1"
    for request_id, raw, stamp, created in (
        ("history-z", "\u2003" + command + "\u2003", "2026-01-01T01:00:00+02:00", "2026-01-01T00:00:00Z"),
        ("history-y", "tool:skip", "2026-01-01T00:30:00Z", "2026-01-01T00:00:00Z"),
        ("history-x", command, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        ("history-w", "other read", "", "2026-01-02T00:00:00Z"),
    ):
        _seed(store, request_id, str(workspace), raw, stamp, created)
    expected = replay._legacy_replay_commands(store, include_times=True)
    assert expected == (
        (command, workspace, "2026-01-01T00:00:00Z"),
        ("other read", workspace, "2026-01-02T00:00:00Z"),
    )

    before = _state(store)
    methods = []
    transport_methods = []
    real_call = GuardStore._native_store_call
    real_request = transport._resident_request

    def observe(self, method, args, *, busy_timeout_seconds=None):
        methods.append(method)
        return real_call(self, method, args, busy_timeout_seconds=busy_timeout_seconds)

    def observe_request(*args, **kwargs):
        status = kwargs["status"]
        identity, caps = status.identity, status.capabilities
        assert identity and caps and (identity.path.resolve(), identity.sha256, caps.build_sha) == original_identity
        assert kwargs["operation"] == "guard_store"
        transport_methods.append(kwargs["request"]["method"])
        return real_request(*args, **kwargs)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("history projection must not derive identity or write an observation")

    monkeypatch.setattr(GuardStore, "_native_store_call", observe)
    monkeypatch.setattr(transport, "_resident_request", observe_request)
    monkeypatch.setattr(GuardStore, "record_local_cli_observation", forbidden)
    monkeypatch.setattr(replay, "identify_unlisted_cli_identities", forbidden)
    assert replay._replay_commands(store, include_times=True) == expected
    assert replay._replay_commands(store, include_times=False) == tuple(
        (text, path, None) for text, path, _ in expected
    )
    if kind == "current":
        assert methods == [replay._HISTORY_METHOD, replay._HISTORY_METHOD]
    else:
        assert replay._HISTORY_METHOD not in methods and methods.count("list_approval_requests") == 2
    assert transport_methods == methods
    assert _selected_identity(kind) == original_identity
    assert _state(store) == before

    # A raw workspace alias must keep the legacy normalization/duplicate
    # ordering and latest timestamp. No partial native plan is accepted.
    alias = str(workspace) + os.sep + "."
    _seed(store, "history-alias", alias, command, "2026-01-03T00:00:00Z", "2026-01-03T00:00:00Z")
    expected_alias = replay._legacy_replay_commands(store, include_times=True)
    assert expected_alias == (
        (command, workspace, "2026-01-03T00:00:00Z"),
        (command, workspace, "2026-01-03T00:00:00Z"),
        ("other read", workspace, "2026-01-02T00:00:00Z"),
    )
    before_alias = _state(store)
    if kind == "current":
        assert store._native_store_call(replay._HISTORY_METHOD, {"include_times": True}) == {
            "compatibility_required": True,
            "commands": [],
        }
    methods.clear()
    transport_methods.clear()
    assert replay._replay_commands(store, include_times=True) == expected_alias
    if kind == "current":
        assert methods[0] == replay._HISTORY_METHOD and "list_approval_requests" in methods
    else:
        assert replay._HISTORY_METHOD not in methods and "list_approval_requests" in methods
    assert transport_methods == methods
    assert _selected_identity(kind) == original_identity
    assert _state(store) == before_alias
