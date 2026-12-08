"""Watch-only regressions for install-time package protection."""

from __future__ import annotations

import os
import shlex
from dataclasses import replace
from pathlib import Path

import pytest

import codex_plugin_scanner.guard.local_supply_chain as local_supply_chain_module
from codex_plugin_scanner.guard.config import GuardConfig
from codex_plugin_scanner.guard.protect import build_protect_payload
from codex_plugin_scanner.guard.runtime.package_request_evaluation import (
    PackageRequestEvaluation,
    SupplyChainUserCopy,
)
from codex_plugin_scanner.guard.store import GuardStore


@pytest.fixture(autouse=True)
def _fake_policy_integrity_keyring(install_fake_system_keyring) -> None:
    install_fake_system_keyring()


def _cloud_validation_block() -> PackageRequestEvaluation:
    message = (
        "Guard Cloud could not validate this package request. Guard blocked the install "
        "rather than bypassing Cloud package protection."
    )
    return PackageRequestEvaluation(
        decision="block",
        policy_action="block",
        enforcement="cloud",
        entitlement_state="active",
        cache_status="miss",
        package_intent_hash="server-memory-intent",
        policy_version="cloud-policy-v1",
        bundle_version="cloud-bundle-v1",
        workspace_fingerprint="watch-only-workspace",
        reasons=({"code": "cloud_validation_error", "message": message, "severity": "high"},),
        packages=({"name": "@modelcontextprotocol/server-memory", "decision": "block"},),
        risk_summary=message,
        user_copy=SupplyChainUserCopy(
            title="Package validation unavailable",
            summary=message,
            next_step="Retry package validation.",
            dashboard_url=None,
            harness_message=message,
        ),
    )


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX package-manager fixture")
def test_watch_only_observes_cloud_validation_block_but_executes_package_install(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    guard_home = tmp_path / "guard-home"
    home = tmp_path / "home"
    home.mkdir()
    marker = tmp_path / "npm-ran.txt"
    executable_dir = tmp_path / "bin"
    executable_dir.mkdir()
    npm = executable_dir / "npm"
    npm.write_text(
        f"#!/bin/sh\nprintf '%s' \"$*\" > {shlex.quote(str(marker))}\n",
        encoding="utf-8",
    )
    npm.chmod(0o755)
    monkeypatch.setenv("PATH", str(executable_dir))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(
        local_supply_chain_module,
        "evaluate_package_request_artifact",
        lambda **_kwargs: _cloud_validation_block(),
    )
    config = replace(
        GuardConfig(
            guard_home=guard_home,
            workspace=workspace,
            security_level="custom",
            risk_actions={"package_script": "allow", "cloud_advisory": "allow"},
        ),
        mode="observe",
    )
    store = GuardStore(guard_home)

    payload, exit_code = build_protect_payload(
        command=["npm", "install", "@modelcontextprotocol/server-memory@latest"],
        store=store,
        workspace_dir=workspace,
        dry_run=False,
        now="2026-08-08T02:00:00Z",
        config=config,
        unsafe_raw_output=False,
    )

    assert exit_code == 0
    assert payload["executed"] is True
    assert marker.read_text(encoding="utf-8") == "install @modelcontextprotocol/server-memory@latest"
    verdict = payload["verdict"]
    assert isinstance(verdict, dict)
    assert verdict["action"] == "allow"
    assert verdict["blocking"] is False
    assert verdict["observe_mode"] is True
    assert verdict["observed_policy_action"] == "block"
    assert "Watch only observed" in str(verdict["reason"])
    evaluation = payload["supply_chain_evaluation"]
    assert isinstance(evaluation, dict)
    assert evaluation["policy_action"] == "block"
    receipt = payload["receipt"]
    assert isinstance(receipt, dict)
    assert receipt["policy_decision"] == "allow"
    envelope = receipt["action_envelope_json"]
    assert isinstance(envelope, dict)
    assert envelope["policy_action"] == "allow"
    assert envelope["observe_mode"] is True
    assert envelope["observed_policy_action"] == "block"

    marker.unlink()

    def failed_config_refresh() -> GuardConfig:
        raise RuntimeError("simulated final authority refresh failure")

    blocked_payload, blocked_exit_code = build_protect_payload(
        command=["npm", "install", "@modelcontextprotocol/server-memory@latest"],
        store=store,
        workspace_dir=workspace,
        dry_run=False,
        now="2026-08-08T02:00:01Z",
        config=config,
        current_config_provider=failed_config_refresh,
        unsafe_raw_output=False,
    )

    assert blocked_exit_code == 2
    assert blocked_payload["executed"] is False
    assert marker.exists() is False
    blocked_verdict = blocked_payload["verdict"]
    assert isinstance(blocked_verdict, dict)
    assert blocked_verdict["action"] == "block"
    assert blocked_verdict["blocking"] is True


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX package-manager fixture")
def test_final_watch_only_refresh_preserves_unused_one_shot_package_approval(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    guard_home = tmp_path / "guard-home"
    executable_dir = tmp_path / "bin"
    executable_dir.mkdir()
    marker = tmp_path / "npm-ran.txt"
    npm = executable_dir / "npm"
    npm.write_text(f"#!/bin/sh\nprintf 'ran' > {shlex.quote(str(marker))}\n", encoding="utf-8")
    npm.chmod(0o755)
    monkeypatch.setenv("PATH", str(executable_dir))
    monkeypatch.setattr(
        local_supply_chain_module,
        "evaluate_package_request_artifact",
        lambda **_kwargs: replace(
            _cloud_validation_block(),
            decision="review",
            policy_action="review",
        ),
    )
    enforcing_config = GuardConfig(
        guard_home=guard_home,
        workspace=workspace,
        security_level="custom",
        risk_actions={"package_script": "allow", "cloud_advisory": "allow"},
    )
    watch_only_config = replace(enforcing_config, mode="observe")
    store = GuardStore(guard_home)
    command = ["npm", "install", "@modelcontextprotocol/server-memory@latest"]
    blocked_payload, blocked_exit_code = build_protect_payload(
        command=command,
        store=store,
        workspace_dir=workspace,
        dry_run=True,
        now="2026-08-08T02:10:00Z",
        config=enforcing_config,
        unsafe_raw_output=False,
    )
    assert blocked_exit_code == 2
    receipt = blocked_payload["receipt"]
    assert isinstance(receipt, dict)
    approval_id = store.record_local_once_approval(
        request_id="watch-only-final-refresh",
        harness="guard-cli",
        artifact_id=str(receipt["artifact_id"]),
        artifact_hash=str(receipt["artifact_hash"]),
        workspace=None,
        publisher=None,
        action="allow",
        created_at="2026-08-08T02:10:01Z",
        expires_at="2026-08-09T02:10:00Z",
    )
    assert approval_id is not None

    payload, exit_code = build_protect_payload(
        command=command,
        store=store,
        workspace_dir=workspace,
        dry_run=False,
        now="2026-08-08T02:10:02Z",
        config=enforcing_config,
        current_config_provider=lambda: watch_only_config,
        unsafe_raw_output=False,
    )

    assert exit_code == 0
    assert payload["executed"] is True
    assert marker.read_text(encoding="utf-8") == "ran"
    assert (
        store.resolve_policy_decision(
            "guard-cli",
            str(receipt["artifact_id"]),
            str(receipt["artifact_hash"]),
            now="2026-08-08T02:10:03Z",
            consume_one_shot=False,
        )
        is not None
    )

    marker.unlink()
    monkeypatch.setattr(store, "claim_approval_reuse_decision", lambda *_args, **_kwargs: False)
    denied_payload, denied_exit_code = build_protect_payload(
        command=command,
        store=store,
        workspace_dir=workspace,
        dry_run=False,
        now="2026-08-08T02:10:04Z",
        config=watch_only_config,
        current_config_provider=lambda: enforcing_config,
        unsafe_raw_output=False,
    )

    assert denied_exit_code == 2
    assert denied_payload["executed"] is False
    assert marker.exists() is False


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX package-manager fixture")
def test_failed_watch_refresh_blocks_without_consuming_one_shot_approval(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    guard_home = tmp_path / "guard-home"
    executable_dir = tmp_path / "bin"
    executable_dir.mkdir()
    marker = tmp_path / "npm-ran.txt"
    npm = executable_dir / "npm"
    npm.write_text(f"#!/bin/sh\nprintf 'ran' > {shlex.quote(str(marker))}\n", encoding="utf-8")
    npm.chmod(0o755)
    monkeypatch.setenv("PATH", str(executable_dir))
    monkeypatch.setattr(
        local_supply_chain_module,
        "evaluate_package_request_artifact",
        lambda **_kwargs: replace(
            _cloud_validation_block(),
            decision="review",
            policy_action="review",
        ),
    )
    enforcing_config = GuardConfig(
        guard_home=guard_home,
        workspace=workspace,
        security_level="custom",
        risk_actions={"package_script": "allow", "cloud_advisory": "allow"},
    )
    watch_only_config = replace(enforcing_config, mode="observe")
    store = GuardStore(guard_home)
    command = ["npm", "install", "@modelcontextprotocol/server-memory@latest"]
    # The one-shot has to match this Watch request. A block verdict is not
    # reusable, and an enforcing receipt hashes to a different request.
    preview_payload, preview_exit_code = build_protect_payload(
        command=command,
        store=store,
        workspace_dir=workspace,
        dry_run=True,
        now="2026-08-08T03:10:00Z",
        config=watch_only_config,
        unsafe_raw_output=False,
    )
    assert preview_exit_code == 0
    assert preview_payload["executed"] is False
    receipt = preview_payload["receipt"]
    assert isinstance(receipt, dict)
    approval_id = store.record_local_once_approval(
        request_id="watch-refresh-failure",
        harness="guard-cli",
        artifact_id=str(receipt["artifact_id"]),
        artifact_hash=str(receipt["artifact_hash"]),
        workspace=None,
        publisher=None,
        action="allow",
        created_at="2026-08-08T03:10:01Z",
        expires_at="2026-08-09T03:10:00Z",
    )
    assert approval_id is not None
    pending: list[bool] = []
    real_pending = local_supply_chain_module._evaluation_uses_saved_package_approval

    def watch_pending(evaluation: object) -> bool:
        result = real_pending(evaluation)
        pending.append(result)
        return result

    monkeypatch.setattr(
        local_supply_chain_module,
        "_evaluation_uses_saved_package_approval",
        watch_pending,
    )
    claims: list[bool] = []
    original_claim = store.claim_approval_reuse_decision

    def claim(*args: object, **kwargs: object) -> object:
        claims.append(True)
        return original_claim(*args, **kwargs)

    monkeypatch.setattr(store, "claim_approval_reuse_decision", claim)

    def failed_config_refresh() -> GuardConfig:
        raise RuntimeError("simulated final authority refresh failure")

    denied_payload, denied_exit_code = build_protect_payload(
        command=command,
        store=store,
        workspace_dir=workspace,
        dry_run=False,
        now="2026-08-08T03:10:02Z",
        config=watch_only_config,
        current_config_provider=failed_config_refresh,
        unsafe_raw_output=False,
    )

    assert denied_exit_code == 2
    assert denied_payload["executed"] is False
    assert marker.exists() is False
    assert True in pending
    assert claims == []
    assert (
        store.resolve_policy_decision(
            "guard-cli",
            str(receipt["artifact_id"]),
            str(receipt["artifact_hash"]),
            now="2026-08-08T03:10:03Z",
            consume_one_shot=False,
        )
        is not None
    )
