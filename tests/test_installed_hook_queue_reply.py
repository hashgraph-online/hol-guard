"""Exercise a committed review and lost reply through the installed worker."""

from __future__ import annotations

import copy
import os
import time

import pytest

from codex_plugin_scanner.guard.config import update_guard_settings
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.store import GuardStore

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1"
        or os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") != "current",
        reason="requires the installed candidate and its resident",
    ),
    pytest.mark.usefixtures("native_hook_force"),
    pytest.mark.native_route_unpinned,
]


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
