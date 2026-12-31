"""Exercise a committed review and lost reply through the installed worker."""

from __future__ import annotations

import copy
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import pytest

from codex_plugin_scanner.guard.config import load_guard_config, update_guard_settings
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.store import GuardStore

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1"
        or os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") not in {"current", "previous"},
        reason="requires the installed candidate and its resident",
    ),
    pytest.mark.usefixtures("native_hook_force"),
    pytest.mark.native_route_unpinned,
]


@pytest.mark.skipif(os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") != "current", reason="current consumer")
def test_published_consumer_requires_a_clean_final_page(tmp_path, monkeypatch):
    from codex_plugin_scanner.guard.resident_evidence_client import ResidentEvidenceClient

    home = tmp_path.resolve()
    guard, workspace = home / ".hol-guard", home / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard))
    store = GuardStore(guard, allow_system_keyring=False)
    writer = ResidentEvidenceClient(store=store)
    assert writer.start()
    worker = HookWorker(store=store, workspace=workspace, home_dir=home, activity_writer=writer, daemon_origin=True)
    try:
        worker.prepare_workspace_policy(workspace, deadline=time.monotonic() + 15, for_readiness=True)
        assert worker.policy_snapshot_publisher.direct_evidence_consumer()
        drain = worker._direct_evidence_drain
        assert drain is not None
        transport = drain._transport
        confirmations = []

        def observing_transport():
            pair = transport()
            if pair is None:
                return None
            executable, send = pair

            def observe(**kwargs):
                reply = send(**kwargs)
                if not reply or not json.loads(kwargs["payload"])["request"]["batch"]["shutdown"]:
                    return reply
                page = json.loads(reply)
                if page.get("observation", {}).get("quiesced") is True:
                    confirmations.append(page["epoch"])
                    if len(confirmations) == 1:
                        # The consumer settled but the enclosing page reports failure.
                        return json.dumps({**page, "failed": True}).encode()
                return reply

            return executable, observe

        monkeypatch.setattr(drain, "_transport", observing_transport)
        assert worker.close(deadline_monotonic=time.monotonic() + 10)
        assert len(confirmations) == 2 and confirmations[0] == confirmations[1]
    finally:
        worker.close()
        writer.stop(timeout_seconds=8)
        close_native_residents(guard)


@pytest.mark.skipif(os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") != "current", reason="current queue reply")
def test_committed_queue_reply_is_bound_and_never_replayed(tmp_path, monkeypatch):
    home, workspace, guard = tmp_path / "home", tmp_path / "workspace", tmp_path / "guard"
    home.mkdir()
    workspace.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard))
    (workspace / "package.json").write_text('{"name":"fixture"}', encoding="utf-8")
    replies = []
    lost = False

    class ObservedStore(GuardStore):
        def _native_store_call(self, method, args, **kwargs):
            reply = super()._native_store_call(method, args, **kwargs)
            if method == "hook_review_pause_effect" and args.get("action") == "queue":
                replies.append(copy.deepcopy(reply))
                if lost:
                    raise TimeoutError("Dropped committed reply")
            return reply

    store = ObservedStore(guard, allow_system_keyring=False)
    update_guard_settings(guard, {"blocked_request_mode": "ask", "approval_wait_timeout_seconds": 300})
    worker = HookWorker(store=store)
    try:
        for index, lost in enumerate((False, False, True), start=1):
            answer = worker.review_http_payload(
                payload={
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "session_id": "review-check",
                    "tool_use_id": f"review-{index}",
                    "cwd": str(workspace),
                    "tool_input": {"command": "npx wrangler --version"},
                },
                params={},
                default_harness="codex",
                home_dir=home,
                guard_home=guard,
                workspace=workspace,
                deadline=time.monotonic() + 15,
            )
            assert len(replies) == index
            reply = replies[-1]
            assert "row" not in reply and "connector_setup" not in reply
            assert set(reply["hook_reply"]) == {"hook_response", "request_id"}
            request_id = replies[0]["request_id"]
            assert reply["request_id"] == reply["hook_reply"]["request_id"] == request_id
            assert reply["hook_reply"]["hook_response"]["approval_request_id"] == request_id
            assert [row["request_id"] for row in store.list_approval_requests()] == [request_id]
            if lost:
                assert answer["policy_action"] == "block"
                assert answer["reason_code"] == "native_review_queue_failed"
            else:
                assert answer["approval_request_id"] == request_id
    finally:
        worker.close()
        close_native_residents(guard)


@pytest.mark.parametrize(
    ("bound", "timeout", "linked"),
    [(True, 120, True), (False, 120, False), (True, 0, False), (True, True, False)],
)
def test_installed_silent_wait_tracks_only_the_linked_review(tmp_path, monkeypatch, bound, timeout, linked):
    from codex_plugin_scanner.guard.hook_review.hook_native_review_approval import queue_native_pre_tool_review
    from codex_plugin_scanner.guard.live_process_identity import (
        CODEX_BROWSER_WAIT_PROCESS_KEY,
        CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY,
        current_process_identity,
    )

    home, workspace, guard = tmp_path / "home", tmp_path / "workspace", tmp_path / "guard"
    home.mkdir()
    workspace.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard))
    process = current_process_identity()
    assert process is not None
    store = GuardStore(guard, allow_system_keyring=False)
    update_guard_settings(guard, {"blocked_request_mode": "safe-alternative", "approval_wait_timeout_seconds": 300})
    try:
        reply = queue_native_pre_tool_review(
            store,
            harness="codex",
            payload={
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "cat package.json"},
                "cwd": str(workspace),
                CODEX_BROWSER_WAIT_PROCESS_KEY: process,
                CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY: timeout,
            },
            native_result={"decision": "review", "minimum_action": "review", "reason": "Review this request."},
            native_receipt=None,
            workspace=workspace,
            guard_home=guard,
            home_dir=home,
            deadline=time.monotonic() + 15,
            exact_token=None,
            review_binding="a" * 64 if bound else None,
            silent=None,
            respond={"native_review": {}},
        )
        assert reply is not None
        request_id = reply["request_id"]
        assert isinstance(request_id, str) and request_id
        assert store.get_approval_request(request_id) is not None
        assert (store.get_guard_operation_for_approval_request(request_id) is not None) is linked
        assert (store.get_request_resume(request_id) is not None) is linked
    finally:
        close_native_residents(guard)


@pytest.fixture
def launch_queue(tmp_path, monkeypatch):
    from codex_plugin_scanner.guard.models import GuardApprovalRequest

    guard = tmp_path / "guard"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard))
    store = GuardStore(guard, allow_system_keyring=False)

    def enqueue(name):
        request = GuardApprovalRequest(
            request_id=name,
            harness="codex",
            artifact_id=f"codex:project:{name}",
            artifact_name=name,
            artifact_hash=f"sha256-{name}",
            policy_action="require-reapproval",
            recommended_scope="artifact",
            changed_fields=("args",),
            source_scope="project",
            config_path=str(tmp_path / "config.toml"),
            review_command=f"hol-guard approvals show {name}",
            approval_url=f"/approvals/{name}",
        )
        return store.add_approval_request(request, "2026-01-01T00:00:00+00:00")

    try:
        yield store, enqueue
    finally:
        close_native_residents(guard)


@pytest.mark.skipif(os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") != "current", reason="current wait helper")
def test_long_launch_wait_survives_storage_contention(launch_queue, tmp_path):
    from codex_plugin_scanner.guard.store_storage_gate import hold_storage_gate

    store, enqueue = launch_queue
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    config = workspace / ".hol-guard.toml"
    config.write_text("approval_wait_timeout_seconds = 900\n", encoding="utf-8")
    assert load_guard_config(store.guard_home, workspace).approval_wait_timeout_seconds == 600
    config.write_text("approval_wait_timeout_seconds = 0\n", encoding="utf-8")
    assert load_guard_config(store.guard_home, workspace).approval_wait_timeout_seconds == 0
    key = enqueue("contended")
    store.resolve_approval_request(
        key,
        resolution_action="block",
        resolution_scope="artifact",
        reason=None,
        resolved_at="2026-01-01T00:00:01+00:00",
    )
    with ThreadPoolExecutor(max_workers=1) as pool:
        with hold_storage_gate(store.guard_home, exclusive=True):
            waiting = pool.submit(store.wait_launch_approvals, [key], 900)
            time.sleep(0.6)
            assert not waiting.done()
        result = waiting.result(timeout=10)
    assert result["resolved"] is True
    assert result["items"][0]["resolution_action"] == "block"


def test_launch_wait_preserves_order_and_scopes_across_resident_versions(launch_queue):
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
    from codex_plugin_scanner.guard.native_approval_scope import ApprovalScopeUnavailableError

    store, enqueue = launch_queue
    first, pending, last = (enqueue(name) for name in ("first", "pending", "last"))
    for key in (first, last):
        store.resolve_approval_request(
            key,
            resolution_action="block",
            resolution_scope="artifact",
            reason=None,
            resolved_at="2026-01-01T00:00:01+00:00",
        )
    expected = [store.get_approval_request(key) for key in (last, first)]
    assert store.wait_launch_approvals([last, pending, first], 0) == {
        "resolved": False,
        "pending_request_ids": [pending],
        "items": expected,
    }
    if os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") == "current":
        assert runtime_offers("native-launch-approval-rows-v1")
        read = store._native_approval_read
        for invalid in (
            {"request_ids": [last, pending]},
            {"request_ids": [first, first]},
            {"request_ids": [last, first], "taken": 1, "after": first},
        ):
            with pytest.raises(ApprovalScopeUnavailableError):
                read("get_launch_approval_rows", invalid)
        assert read("get_launch_approval_rows", {"request_ids": [last, first], "taken": 1, "after": last}) == {
            "items": expected[1:],
            "complete": True,
        }


def test_launch_wait_reads_resident_resolution(launch_queue, monkeypatch):
    from codex_plugin_scanner.guard import native_runtime

    store, enqueue = launch_queue
    selected = native_runtime.native_runtime_status()
    assert selected.identity is not None and selected.capabilities is not None
    assert selected.identity.path.resolve() == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    expected = selected.identity.path
    if "native-launch-approval-wait-v1" not in selected.capabilities.features:
        assert os.environ["HOL_GUARD_MCP_RUNTIME_KIND"] == "previous"
        helper = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
        assert helper.manifest and helper.compatible and helper.available
        assert helper.identity is not None
        expected = helper.identity.path
        assert expected.resolve() != selected.identity.path.resolve()

    key = enqueue("delayed")
    assert store.wait_launch_approvals([key], 0)["pending_request_ids"] == [key]
    dispatched = Event()
    paths = []
    run = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        if args == ("launch-approval-wait", "--stdin"):
            paths.append(path)
            dispatched.set()
        return run(path, args, **kwargs)

    monkeypatch.setattr(native_runtime, "_run_native_process", observe)
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting = pool.submit(store.wait_launch_approvals, [key], 5)
        assert dispatched.wait(10)
        time.sleep(0.15)
        assert not waiting.done()
        store.resolve_approval_request(
            key,
            resolution_action="allow",
            resolution_scope="artifact",
            reason=None,
            resolved_at="2026-01-01T00:00:01+00:00",
        )
        result = waiting.result(timeout=10)
    assert paths == [expected]
    row = store.get_approval_request(key)
    assert row is not None and row["resolution_action"] == "allow"
    assert result == {"resolved": True, "pending_request_ids": [], "items": [row]}


@pytest.mark.skipif(os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") != "current", reason="current snapshot plan")
def test_launch_snapshot_preserves_pending_order_and_returns_only_resolved_rows(launch_queue):
    from codex_plugin_scanner.guard.native_approval_scope import ApprovalScopeUnavailableError
    from codex_plugin_scanner.guard.native_runner_authority import native_runner_authority

    store, enqueue = launch_queue
    guard = store.guard_home
    first, second = enqueue("first"), enqueue("second")
    missing = [f"missing-{index}" for index in range(128)]
    ids = [second, *missing, first]
    plan = native_runner_authority(
        "hook_launch_approval",
        {"request_ids": ids, "complete": True, "json": False, "tier": "native-or-center"},
        guard_home=guard,
    )
    assert plan["wait"] is True and plan["snapshot"] is True
    assert store.wait_launch_approvals(ids, 0) == {
        "resolved": False,
        "pending_request_ids": ids,
        "items": [],
    }
    store.resolve_approval_request(
        first,
        resolution_action="block",
        resolution_scope="artifact",
        reason=None,
        resolved_at="2026-01-01T00:00:01+00:00",
    )
    result = store.wait_launch_approvals(plan["request_ids"], 0)
    row = store.get_approval_request(first)
    assert row is not None and row["resolution_action"] == "block"
    assert result == {"resolved": False, "pending_request_ids": [second, *missing], "items": [row]}
    with pytest.raises(ApprovalScopeUnavailableError):
        store.wait_launch_approvals([first, first], 0)
    assert store.wait_launch_approvals([first], 0) == {
        "resolved": True,
        "pending_request_ids": [],
        "items": [row],
    }


@pytest.mark.skipif(os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") != "current", reason="current settlement")
def test_launch_settlement_rejects_reordered_partial_results_and_recovers(launch_queue):
    from codex_plugin_scanner.guard.native_hook_availability import offline_availability
    from codex_plugin_scanner.guard.native_runner_authority import (
        NativeRunnerAuthorityRefusalError,
        native_runner_authority,
    )

    store, enqueue = launch_queue
    ids = [enqueue(name) for name in ("a", "b", "c", "d")][::-1]
    request = {
        "request_ids": ids,
        "complete": True,
        "json": False,
        "tier": "native-or-center",
        "center_url": "/approvals",
    }

    def settle(**updates):
        return native_runner_authority("hook_launch_approval", {**request, **updates}, guard_home=store.guard_home)

    def poll():
        result = store.wait_launch_approvals(settle()["request_ids"], 0)
        fields = offline_availability()["launch_settlement_fields"]
        assert fields == ["request_id", "status", "resolution_action"]
        result["items"] = [{key: row[key] for key in fields} for row in result["items"]]
        return result

    for complete, batch in ((False, ids[::2]), (True, ids[1::2])):
        for key in batch:
            store.resolve_approval_request(
                key,
                resolution_action="block",
                resolution_scope="artifact",
                reason=None,
                resolved_at="2026-01-01T00:00:01+00:00",
            )
        result = poll()
        assert result["resolved"] is complete
        if complete:
            assert settle(result=result)["operation"]["status"] == "blocked"
            continue
        assert result["pending_request_ids"] == ids[1::2]
        for key in ("pending_request_ids", "items"):
            with pytest.raises(NativeRunnerAuthorityRefusalError):
                settle(result={**result, key: result[key][::-1]})
            assert settle(result=result)["operation"]["status"] == "waiting_on_approval"
