"""Verify the installed workspace launcher against a real resident and grant store."""

from __future__ import annotations

import os
import secrets
import socket
import threading
from dataclasses import replace
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.approval_gate import update_settings
from codex_plugin_scanner.guard.local_cli_trust import utc_now
from codex_plugin_scanner.guard.local_clis.local_cli_api import LocalCliApiService
from codex_plugin_scanner.guard.native_process_stop_scope import native_process_stop_scope
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.runtime import restricted_workspace_grant_lookup as lookup
from codex_plugin_scanner.guard.runtime.local_cli_identity import identify_unlisted_cli
from codex_plugin_scanner.guard.store import GuardStore

pytestmark = [
    pytest.mark.skipif(
        os.name != "posix" or os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1",
        reason="requires an installed Unix workspace launcher",
    ),
    pytest.mark.usefixtures("native_hook_force"),
    pytest.mark.native_route_unpinned,
]


def test_git_watch_quarantines_only_new_links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess
    import tempfile

    from codex_plugin_scanner.guard.native_runtime import native_runtime_status
    from codex_plugin_scanner.guard.runtime.restricted_workspace_git_links import GitDataWatch, watched_git_data

    root = tmp_path.resolve()
    guard, workspace = root / "guard", root / "workspace"
    guard.mkdir(mode=0o700)
    workspace.mkdir()
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard))
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    subprocess.run(["git", "init", "-q", "--template="], cwd=workspace, check=True)
    hooks = workspace / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    existing, added = hooks / "existing", hooks / "added"
    existing.symlink_to("../../original")
    selected = native_runtime_status().identity
    assert selected and selected.path.samefile(os.environ["HOL_GUARD_NATIVE_BINARY"])
    try:
        for insert in (True, False):
            watch = GitDataWatch()
            with watched_git_data(watch, {"linked_git": None}, workspace=workspace, guard_home=guard):
                assert list((guard / "contained-git-links").glob("*.json"))
                if insert:
                    added.symlink_to("../../new")
            watch.require()
            assert existing.is_symlink() and not added.is_symlink()
            assert not list((guard / "contained-git-links").glob("*.json"))
            assert not list(root.glob("hol-guard-git-check-*"))
            assert native_runtime_status().identity == selected
        saved = [link for link in (guard / "quarantined-git-links").rglob("*") if link.is_symlink()]
        assert len(saved) == 1 and os.readlink(saved[0]) == "../../new"
    finally:
        close_native_residents(guard)


def test_state_grant_is_bound_to_both_receipts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    workspace = tmp_path / "workspace"
    guard = tmp_path / "guard"
    home.mkdir()
    workspace.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard))
    tool = workspace / "samplecli"
    tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    tool.chmod(0o755)
    command = "./samplecli status"
    identity = identify_unlisted_cli(command, cwd=workspace, home_dir=home)
    assert identity is not None
    store = GuardStore(guard)
    try:
        store.record_local_cli_observation(identity, seen_at=utc_now(), surface="cli")
        # Ask the same resident before and after the grant is recorded.
        with lookup.grant_store(store):
            assert lookup.decided_grant(command, workspace=workspace, home=home) is None
        passphrase = secrets.token_urlsafe(24)
        update_settings(
            guard,
            {"enabled": True, "new_password": passphrase, "confirm_password": passphrase, "cooldown_seconds": 0},
        )
        LocalCliApiService(store=store).apply(
            {
                "cli_id": identity.cli_id,
                "identity_hash": identity.identity_hash,
                "name": identity.name,
                "kind": identity.kind,
                "state": "allowed",
                "previous_revision": store.read_local_cli_revision(),
                "session_nonce": secrets.token_hex(16),
                "approval_password": passphrase,
                "capabilities": {"state-dir-read": "on"},
            }
        )
        with lookup.grant_store(store):
            with pytest.raises(lookup.RestrictedPytestError, match=lookup.GRANT_CHANGED):
                lookup.require_unchanged(None, command, workspace=workspace, home=home)
            grant = lookup.decided_grant(command, workspace=workspace, home=home)
            assert grant is not None and grant.capabilities == ("state-dir-read",)
            service = LocalCliApiService(store=store)

            def listed() -> dict[str, object]:
                items = service.list_items(identity_hash=identity.identity_hash)["items"]
                assert isinstance(items, list) and len(items) == 1 and isinstance(items[0], dict)
                return items[0]

            assert "suggested_capability" not in listed()
            address = socket.inet_ntoa(socket.INADDR_LOOPBACK.to_bytes(4, "big"))
            denied = [f"Error: connect EPERM {address}:8080".encode()]
            lookup.granted_denial_note(replace(grant, capabilities=("loopback-network",)))(denied)
            assert "suggested_capability" not in listed()
            lookup.granted_denial_note(grant)(denied)
            item = listed()
            assert item["suggested_capability"] == "loopback-network"
            capabilities = item["capabilities"]
            assert isinstance(capabilities, dict) and capabilities["loopback-network"] == "off"
            state = home / ".samplecli"
            state.mkdir()
            expected = lookup.expected_grant(grant, home)
            assert expected.state_dir == str(state.resolve())
            assert lookup.expected_grant(replace(grant, name="gnupg"), home).state_dir is None

            def recheck() -> None:
                lookup.require_unchanged(grant, command, workspace=workspace, home=home, expected=expected)

            recheck()

            def target(*capabilities: str) -> Path | None:
                return lookup.require_unchanged(
                    grant,
                    command,
                    workspace=workspace,
                    home=home,
                    expected=expected,
                    effective_capabilities=list(capabilities),
                )

            assert target() is None
            assert target("state-dir-write") is None
            assert target("state-dir-read", "state-dir-read") is None
            selected = target("state-dir-read")
            assert selected == state.resolve()
            private = tmp_path / "private"
            private.mkdir()
            lookup.link_state_dir(private, selected)
            link = private / state.name
            assert link.is_symlink() and link.resolve() == selected
            link.unlink()
            state.rmdir()
            state.symlink_to(workspace, target_is_directory=True)
            lookup.link_state_dir(private, selected)
            assert not list(private.iterdir())
            with pytest.raises(lookup.RestrictedPytestError, match=lookup.GRANT_CHANGED):
                target("state-dir-read")
            state.unlink()
            state.mkdir()
            assert target("state-dir-read") == selected
            other = tmp_path / "other"
            other.mkdir()
            alias = tmp_path / "alias"
            alias.symlink_to(home, target_is_directory=True)
            original = lookup.expected_grant(grant, alias)
            assert original == expected
            alias.unlink()
            alias.symlink_to(other, target_is_directory=True)
            with pytest.raises(lookup.RestrictedPytestError, match=lookup.GRANT_CHANGED):
                lookup.require_unchanged(grant, command, workspace=workspace, home=alias, expected=original)
            stop = threading.Event()
            stop.set()
            with (
                native_process_stop_scope(stop),
                pytest.raises(lookup.RestrictedPytestError, match=lookup.GRANT_CHANGED),
            ):
                lookup.expected_grant(grant, home)
            state.rename(home / "original")
            state.symlink_to(other, target_is_directory=True)
            with pytest.raises(lookup.RestrictedPytestError, match=lookup.GRANT_CHANGED):
                recheck()
            state.unlink()
            (home / "original").rename(state)
            recheck()
            close_native_residents(guard)
            store.upsert_local_cli_grant(
                identity=identity,
                state="blocked",
                expected_revision=store.read_local_cli_revision(),
                updated_at=utc_now(),
            )
            with pytest.raises(lookup.RestrictedPytestError, match=lookup.GRANT_BLOCKED):
                lookup.decided_grant(command, workspace=workspace, home=home)
            with pytest.raises(lookup.RestrictedPytestError, match=lookup.GRANT_CHANGED):
                recheck()
    finally:
        close_native_residents(guard)


@pytest.mark.parametrize(
    ("raw_action", "raw_grant", "action", "with_grant", "mutation", "expected"),
    [
        ("allow", False, "allow", True, None, "changed"),
        ("review", False, "review", True, None, "changed"),
        ("block", False, "block", True, None, "changed"),
        ("review", False, "allow-contained-with-grant", True, None, "changed"),
        ("allow-contained-with-grant", True, "allow", False, None, "changed"),
        ("allow-contained-with-grant", True, "allow-contained-with-grant", False, None, "changed"),
        ("allow-contained-with-grant", True, "allow-contained-with-grant", True, "identity", "changed"),
        ("allow-contained-with-grant", True, "allow-contained-with-grant", True, "capability", "changed"),
        ("allow-contained-with-grant", True, "allow-contained-with-grant", True, "route", "changed"),
        ("allow", True, "allow", False, None, "changed"),
        ("unrecognized", False, "unrecognized", False, None, "changed"),
        ("allow", False, "allow", False, None, "none"),
        ("review", False, "review", False, None, "none"),
        ("sandbox-required", False, "sandbox-required", False, None, "none"),
        ("block", False, "block", False, None, "blocked"),
        ("allow-contained-with-grant", True, "allow-contained-with-grant", True, None, "grant"),
    ],
)
def test_decoded_grant_requires_contained_action(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    raw_action: str,
    raw_grant: bool,
    action: str,
    with_grant: bool,
    mutation: str | None,
    expected: str,
) -> None:
    """A verifier cannot change which action or grant the resident answered."""
    from contextlib import nullcontext
    from types import SimpleNamespace
    from typing import cast

    from codex_plugin_scanner.guard import local_cli_hook
    from codex_plugin_scanner.guard.mdm import runtime_request

    store = cast(
        GuardStore,
        SimpleNamespace(
            guard_home=tmp_path,
            path=tmp_path / "guard.db",
            guard_source="synthetic",
            _repair_store_permissions=lambda: None,
        ),
    )
    calls: list[str] = []
    monkeypatch.setattr(local_cli_hook, "ensure_resident_prerequisite", lambda *_: True)
    monkeypatch.setattr(local_cli_hook.store_storage_gate, "hold_storage_gate", lambda *_, **__: nullcontext())

    def grant_fields() -> dict[str, object]:
        return {
            "cli_id": "local-cli.sample-aaaaaaaa",
            "identity_hash": "a" * 64,
            "name": "sample",
            "capabilities": ["loopback-network"],
        }

    def route_fields() -> dict[str, object]:
        return {**local_cli_hook._WIRE["route"], "reason": "synthetic"}

    def observe(**kwargs: object) -> dict[str, object]:
        calls.append("observation")
        request = cast("dict[str, object]", kwargs["request"])
        payload: dict[str, object] = {"action": raw_action}
        if raw_grant:
            payload.update(contained_grant=grant_fields(), contained_route=route_fields())
        return {
            "schema": local_cli_hook._RESULT_SCHEMA,
            "request_id": request["request_id"],
            "request_sha256": "sha256:" + local_cli_hook._canonical_request_sha256(request),
            "status": "ok",
            "code": "ok",
            "payload": payload,
        }

    def settle(_feature: str, _command: str, request: dict[str, object], **_: object) -> dict[str, object]:
        calls.append(str(request["operation"]))
        grant, route = grant_fields(), route_fields()
        if mutation == "identity":
            grant["identity_hash"] = "b" * 64
        elif mutation == "capability":
            grant["capabilities"] = ["state-dir-read"]
        elif mutation == "route":
            route["reason"] = "different reason"
        return {
            "action": action,
            "grant": grant if with_grant else None,
            "route": route if with_grant else None,
        }

    monkeypatch.setattr(local_cli_hook, "_resident_request", observe)
    monkeypatch.setattr(runtime_request, "runtime_answer", settle)
    with lookup.grant_store(store):
        if expected in ("changed", "blocked"):
            reason = lookup.GRANT_CHANGED if expected == "changed" else lookup.GRANT_BLOCKED
            with pytest.raises(lookup.RestrictedPytestError, match=reason):
                lookup.decided_grant("sample", workspace=tmp_path, home=tmp_path)
        else:
            grant = lookup.decided_grant("sample", workspace=tmp_path, home=tmp_path)
            if expected == "grant":
                assert grant is not None and grant.capabilities == ("loopback-network",)
            else:
                assert grant is None
    assert calls == ["observation", "settle"]
