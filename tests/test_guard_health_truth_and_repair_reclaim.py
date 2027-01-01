"""Tests for CLI containment health probing, probe caching, and dead-foreign repair reclaim."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from codex_plugin_scanner.guard.cli.approval_commands import run_approval_command
from codex_plugin_scanner.guard.routes.repair_calls import daemon_registration
from codex_plugin_scanner.guard.runtime import containment_health
from codex_plugin_scanner.guard.store import GuardStore


def test_approvals_list_passes_probed_containment_health_to_snapshot(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / ".hol-guard", prime_policy_integrity=False)
    expected_probe = {"backend": "seatbelt", "probe_enforced": True}
    captured: dict[str, object] = {}

    def fake_snapshot(**kwargs: object) -> dict[str, object]:
        captured.update(kwargs)
        return {"ok": True}

    with (
        patch(
            "codex_plugin_scanner.guard.cli.approval_commands._probe_cli_containment_health",
            return_value=expected_probe,
        ),
        patch(
            "codex_plugin_scanner.guard.cli.approval_commands.build_runtime_snapshot",
            side_effect=fake_snapshot,
        ),
    ):
        result = run_approval_command(argparse.Namespace(approvals_command="list"), store=store, workspace=None)

    assert result == {"ok": True}
    assert captured["containment_health"] == expected_probe


def test_containment_health_probe_caches_valid_enforced_result(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    guard_home.mkdir(parents=True, exist_ok=True)
    fp = "a" * 64
    sample_payload = containment_health.ContainmentHealthEvidence(
        backend=containment_health.ContainmentBackend.MACOS_SANDBOX,
        backend_digest="b" * 64,
        policy_contract_digest=containment_health.CONTAINMENT_POLICY_CONTRACT_DIGEST,
        daemon_fingerprint=fp,
        runtime_fingerprint=fp,
        probe_at=datetime.now(timezone.utc).isoformat(),
        probe_enforced=True,
    ).to_dict()
    containment_health._probe_cache.clear()
    with patch(
        "codex_plugin_scanner.guard.native_execution.containment_health_probe_native",
        return_value=sample_payload,
    ) as mock_probe:
        first = containment_health.probe_containment_health(daemon_fingerprint=fp, guard_home=guard_home)
        second = containment_health.probe_containment_health(daemon_fingerprint=fp, guard_home=guard_home)

    assert first.probe_enforced is True
    assert second == first
    assert mock_probe.call_count == 1


def test_daemon_registration_reclaims_same_port_predecessor_and_leaves_live_other_port(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    guard_home.mkdir(parents=True, exist_ok=True)
    store = GuardStore(guard_home, prime_policy_integrity=False)
    now = datetime.now(timezone.utc).isoformat()
    (guard_home / "daemon-state.json").write_text(
        json.dumps({"state_id": "serving-session-2", "session_id": "serving-session-2", "started_at": now}),
        encoding="utf-8",
    )
    # 1) Foreign row on the SAME port is guaranteed dead predecessor -> reclaimed.
    store.upsert_runtime_state(
        session_id="dead-predecessor-1",
        daemon_host="127.0.0.1",
        daemon_port=5475,
        started_at=now,
        last_heartbeat_at=now,
    )
    reclaimed = daemon_registration(store, {"port": 5475})
    assert reclaimed == {"session_id": "serving-session-2", "expected": "serving-session-2"}

    # 2) Foreign row on ANOTHER port with a fresh heartbeat -> preserved.
    store.upsert_runtime_state(
        session_id="other-live-session",
        daemon_host="127.0.0.1",
        daemon_port=5499,
        started_at=now,
        last_heartbeat_at=now,
    )
    preserved = daemon_registration(store, {"port": 5475})
    assert preserved == {"session_id": "other-live-session", "expected": "serving-session-2"}

    # 3) Foreign row on ANOTHER port with a stale heartbeat (>60s) -> reclaimed.
    stale = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
    store.upsert_runtime_state(
        session_id="other-dead-session",
        daemon_host="127.0.0.1",
        daemon_port=5499,
        started_at=stale,
        last_heartbeat_at=stale,
    )
    reclaimed_stale = daemon_registration(store, {"port": 5475})
    assert reclaimed_stale == {"session_id": "serving-session-2", "expected": "serving-session-2"}


def test_live_hook_verification_cache_reuses_healthy_proof_and_never_caches_failures(
    tmp_path: Path, monkeypatch
) -> None:
    from codex_plugin_scanner.guard import approvals, native_harness_client
    from codex_plugin_scanner.guard.runtime_health_probe_cache import clear_runtime_health_probe_caches

    clear_runtime_health_probe_caches()
    store = GuardStore(tmp_path / "guard-home")
    calls: list[dict[str, object]] = []

    def fake_ask(op: str, context, **kwargs):
        calls.append({"op": op, "kwargs": kwargs})
        if len(calls) == 1:
            return {"verified": {"claude-code": True}}
        if len(calls) == 2:
            # Missing an active harness must not be cached as healthy.
            return {"verified": {"claude-code": True}}
        return {"verified": {"claude-code": False}}

    monkeypatch.setattr(native_harness_client, "ask", fake_ask)
    installs = [{"harness": "claude-code", "active": True, "manifest": {"v": 1}}]

    # First call populates the 15s cache; second identical call hits cache.
    assert approvals._live_hook_verification(installs, store) == {"claude-code": True}
    assert approvals._live_hook_verification(installs, store) == {"claude-code": True}
    assert len(calls) == 1

    # Partial result missing an active harness is never cached.
    two_active = [
        {"harness": "claude-code", "active": True, "manifest": {"v": 1}},
        {"harness": "cursor", "active": True, "manifest": {"v": 1}},
    ]
    assert approvals._live_hook_verification(two_active, store) == {"claude-code": True}
    assert approvals._live_hook_verification(two_active, store) == {"claude-code": False}
    assert len(calls) == 3

    # Explicit False result is never cached either.
    assert approvals._live_hook_verification(two_active, store) == {"claude-code": False}
    assert len(calls) == 4

    # The expected hooks depend on the workspace: the healthy answer is still
    # cached for the first install, and another workspace is asked again.
    moved = [{**installs[0], "workspace": "/workspace/app"}]
    assert approvals._live_hook_verification(installs, store) == {"claude-code": True}
    assert len(calls) == 4
    assert approvals._live_hook_verification(moved, store) == {"claude-code": False}
    assert len(calls) == 5
    clear_runtime_health_probe_caches()
