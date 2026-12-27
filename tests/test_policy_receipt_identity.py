"""Generic application receipts follow the runtime identity across syncs."""

import urllib.error
from email.message import Message
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime import runner
from codex_plugin_scanner.guard.store import GuardStore
from tests.support import cloud_sync_transport
from tests.test_guard_runtime import _seed_guard_cloud
from tests.test_policy_bundle_delivery_runtime import _stub_sync

NOW = "2026-09-01T12:00:00Z"


@pytest.mark.parametrize("paired", [True, False])
def test_generic_application_uses_current_machine_without_relabeling_stored_receipts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, paired: bool
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _seed_guard_cloud(store, workspace_id="workspace-a")
    installation = store.get_or_create_installation_id()
    machine = "paired-machine" if paired else installation
    if paired:
        store.set_sync_payload("runtime_session_summary", {"runtime_device_id": machine}, NOW)
    bundle = {
        "contractVersion": "guard-policy-bundle.v2",
        "bundleVersion": 7,
        "bundleHash": "sha256:" + "b" * 64,
        "issuedAt": NOW,
        "workspaceId": "workspace-a",
        "payload": {
            "apiVersion": "guard.hashgraphonline.com/v1alpha1",
            "kind": "GuardPolicy",
            "metadata": {"id": "policy.sample", "name": "Sample", "revision": 1},
            "spec": {"defaults": {"mode": "observe", "defaultAction": "warn"}, "rules": []},
        },
    }
    _stub_sync(monkeypatch, {"syncedAt": NOW, "receiptsStored": 0, "policyBundle": bundle})
    runner.sync_receipts(store)
    stored = store.get_sync_payload("policy_bundle_ack")
    assert isinstance(stored, dict)
    assert stored["status"] == "applied"
    assert stored["deviceId"] == machine
    assert stored["bundleHash"] == bundle["bundleHash"]
    context = runner._receipt_sync_context(store, local_guard_online_at=NOW)
    assert context["deviceId"] == installation
    assert context["policyBundleAcknowledgementV2"] == stored

    def rate_limited(request, **kwargs):
        raise urllib.error.HTTPError(request.full_url, 429, "Rate limited", Message(), None)

    with monkeypatch.context() as limited:
        limited.setattr(cloud_sync_transport, "_urlopen_json_with_timeout_retry", rate_limited)
        summary = runner.sync_runtime_session(store, session={"session_id": "session-live", "created_at": NOW})
    assert summary["runtime_session_sync_reason"] == "runtime_session_rate_limited"
    assert summary["runtime_device_id"] == machine
    assert runner._receipt_sync_context(store, local_guard_online_at=NOW)["policyBundleAcknowledgementV2"] == stored

    store.set_sync_payload("runtime_session_summary", {"runtime_device_id": "different-machine"}, NOW)
    assert "policyBundleAcknowledgementV2" not in runner._receipt_sync_context(store, local_guard_online_at=NOW)
    assert store.get_sync_payload("policy_bundle_ack") == stored

    runner.sync_receipts(store)
    fresh = runner._receipt_sync_context(store, local_guard_online_at=NOW)["policyBundleAcknowledgementV2"]
    assert isinstance(fresh, dict)
    assert fresh["deviceId"] == "different-machine"
    assert fresh["status"] == "applied"


def test_rejected_v2_bundle_retries_same_machine_failure(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _seed_guard_cloud(store, workspace_id="workspace-a")
    installation = store.get_or_create_installation_id()
    store.set_sync_payload("runtime_session_summary", {"runtime_device_id": "paired-machine"}, NOW)
    runner._clear_policy_bundle_authority_reporting_failure(
        store,
        NOW,
        policy_bundle_last_error={"reason": "invalid_signature"},
        managed_controls_publish=None,
        runtime_device_id="paired-machine",
        device_id=installation,
        device_name="desktop",
        policy_bundle={
            "contractVersion": "guard-policy-bundle.v2",
            "workspaceId": "workspace-a",
            "bundleVersion": 7,
            "bundleHash": "sha256:" + "b" * 64,
        },
        reason="invalid_signature",
    )
    stored = store.get_sync_payload("policy_bundle_ack")
    assert isinstance(stored, dict)
    assert stored["status"] == "failed"
    assert stored["sequence"] == 1
    assert stored["deviceId"] == "paired-machine"
    assert runner._receipt_sync_context(store, local_guard_online_at=NOW)["policyBundleAcknowledgementV2"] == stored
