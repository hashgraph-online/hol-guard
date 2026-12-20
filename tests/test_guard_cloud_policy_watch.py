"""A policy hint can wake signed sync without granting remote operations."""

from pathlib import Path
from threading import Event
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.runtime import cloud_policy_watch as watch
from codex_plugin_scanner.guard.runtime.cloud_policy_revision import (
    note_unleased_policy_handoff,
    observe_cloud_policy_revision,
    register_cloud_policy_wake,
    reset_cloud_policy_revisions,
)
from codex_plugin_scanner.guard.store import GuardStore


@pytest.fixture
def run(monkeypatch, tmp_path: Path):
    store = Mock(spec=GuardStore, guard_home=tmp_path)
    reset_cloud_policy_revisions()
    monkeypatch.setattr(watch, "command_queue_should_poll", lambda _: False)
    monkeypatch.setattr(watch, "command_queue_oauth_target", lambda _: ("device", "workspace"))
    monkeypatch.setattr(watch, "_resolve_guard_sync_auth_context", lambda _: {"sync_url": "test-sync"})
    monkeypatch.setattr(watch, "guard_api_base_path", lambda _: "")

    def execute(*responses, record=None, sync_results=None):
        delays, requests, syncs = [], [], []
        refreshes = iter(sync_results or ())

        def sync(_store):
            syncs.append(len(requests))
            result = next(refreshes, {})
            if isinstance(result, Exception):
                raise result
            if callable(result):
                return result()
            return result

        monkeypatch.setattr(watch, "sync_policy_receipts", sync)

        def request(auth, **options):
            assert auth == {"sync_url": "test-sync"}
            requests.append(options)
            response = responses[len(requests) - 1]
            if isinstance(response, Exception):
                raise response
            return response

        def wait(delay):
            delays.append(delay)
            return len(delays) > len(responses)

        monkeypatch.setattr(watch, "request_json", request)
        stop = Mock(spec=Event)
        stop.wait.side_effect = wait
        stop.is_set.return_value = False
        watch.watch_unleased_policy(store, stop, record or pytest.fail)
        return delays, requests, syncs

    yield execute
    reset_cloud_policy_revisions()


def test_publication_and_undo_without_generic_commands(run):
    _, requests, wakes = run(*({"policyRevision": r} for r in [None, "v2@2", "v2@2", "v1@3", None]))
    assert wakes == [1, 2, 4, 5]
    assert requests[0] == {
        "method": "POST",
        "base_path": "/api/guard/policy/sync",
        "path": "/watch",
        "payload": {"workspaceId": "workspace", "deviceId": "device"},
    }
    assert [r["payload"]["previous"] for r in requests[1:]] == [None, "v2@2", "v2@2", "v1@3"]


def test_watch_uses_the_configured_api_prefix(run, monkeypatch):
    def prefix(issuer):
        assert issuer == "test-sync"
        return "/custom"

    monkeypatch.setattr(watch, "guard_api_base_path", prefix)
    _, requests, _ = run({"policyRevision": None})
    assert requests[0]["base_path"] == "/custom/api/guard/policy/sync"


def test_first_live_revision_covers_startup_race(run):
    _, _, wakes = run({"policyRevision": "v1"}, {"policyRevision": "v1"})
    assert wakes == [1]


def test_unleased_hint_does_not_consume_next_lease_revision(run, tmp_path):
    key = str(tmp_path.resolve())
    assert not observe_cloud_policy_revision(key, {"policyRevision": "v1"})
    # A failed signed refresh in the unleased lane must not consume the
    # resumed lease channel's hint.
    _, _, syncs = run(
        {"policyRevision": "v2"},
        {"policyRevision": "v2"},
        sync_results=[OSError("synthetic failure"), OSError("synthetic failure")],
        record=lambda _: None,
    )
    assert syncs == [1, 2]
    resumed_wakes = []
    unregister = register_cloud_policy_wake(key, lambda: resumed_wakes.append(True))
    try:
        assert observe_cloud_policy_revision(key, {"policyRevision": "v2"})
        assert not observe_cloud_policy_revision(key, {"policyRevision": "v2"})
        assert resumed_wakes == [True]
    finally:
        unregister()


def test_offline_and_invalid_responses_keep_cursor(run):
    errors = []
    delays, requests, wakes = run(
        {"policyRevision": None},
        OSError(),
        {},
        {"policyRevision": 1},
        {"policyRevision": "x" * 129},
        OSError(),
        OSError(),
        {"policyRevision": "v3"},
        record=errors.append,
    )
    assert errors == ["policy_watch_failed"]
    assert delays == [3, 2, 5, 10, 20, 40, 60, 60, 2]
    assert requests[-1]["payload"]["previous"] is None
    assert wakes == [1, 8]


def test_recovery_rearms_redacted_warning(run):
    errors = []
    run(OSError("private"), {}, {"policyRevision": None}, OSError("private"), record=errors.append)
    assert errors == ["policy_watch_failed", "policy_watch_failed"]


def test_unpaired_devices_do_not_report_outages(run, monkeypatch):
    def unpaired(_):
        raise watch.GuardSyncNotConfiguredError("local")

    monkeypatch.setattr(watch, "command_queue_oauth_target", unpaired)
    delays, requests, wakes = run({}, {})
    assert delays == [3, 5, 5]
    assert requests == wakes == []


def test_active_lease_skips_transport(run, monkeypatch):
    monkeypatch.setattr(watch, "command_queue_should_poll", lambda _: True)
    _, requests, wakes = run({}, {})
    assert requests == wakes == []


def test_changed_pairing_discards_response_and_cursor(run, monkeypatch):
    targets = iter([("a", "one")] * 4 + [("b", "two")] * 4)
    monkeypatch.setattr(watch, "command_queue_oauth_target", lambda _: next(targets))
    _, requests, wakes = run({"policyRevision": None}, {"policyRevision": "v1"}, {"policyRevision": None})
    assert requests[-1]["payload"] == {"workspaceId": "two", "deviceId": "b"}
    assert wakes == [1, 3]


@pytest.mark.parametrize(
    "failure",
    [OSError("synthetic failure"), {"remote_policy_sync_blocked": True}, {"remote_policy_sync_retryable": True}],
)
def test_equal_hint_retries_until_signed_refresh_succeeds(run, failure):
    errors = []
    _, requests, syncs = run(
        *({"policyRevision": r} for r in ["v1", "v2", "v2", "v2"]),
        sync_results=[{}, failure, {}],
        record=errors.append,
    )
    assert [x["payload"].get("previous") for x in requests] == [None, "v1", "v1", "v2"]
    assert syncs == [1, 2, 3]
    assert errors == ["policy_watch_failed"]


def test_first_lease_hint_wakes_after_unleased_handoff(tmp_path):
    key = str(tmp_path.resolve())
    wakes = []
    unregister = register_cloud_policy_wake(key, lambda: wakes.append(True))
    try:
        note_unleased_policy_handoff(key)
        assert not observe_cloud_policy_revision(key, {})
        assert observe_cloud_policy_revision(key, {"policyRevision": None})
        assert not observe_cloud_policy_revision(key, {"policyRevision": None})
        assert wakes == [True]
    finally:
        unregister()
        reset_cloud_policy_revisions()


def test_pairing_changed_during_refresh_does_not_advance_cursor(run, monkeypatch):
    binding = ("device", "workspace")
    monkeypatch.setattr(watch, "command_queue_oauth_target", lambda _: binding)

    def change_binding():
        nonlocal binding
        binding = ("new-device", "new-workspace")
        return {}

    _, requests, syncs = run(
        {"policyRevision": "v1"},
        {"policyRevision": "v2"},
        sync_results=[change_binding, {}],
    )
    assert syncs == [1, 2]
    assert requests[1]["payload"] == {"workspaceId": "new-workspace", "deviceId": "new-device"}
