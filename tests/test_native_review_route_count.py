"""Each hook the daemon delivers is counted on exactly one native route.

When the daemon asks the resident's direct lane and it answers, the resident
counts that answer itself. Recording ``native_resident`` as well would count the
same hook twice and Gauntlet's reconciliation would refuse the case.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from codex_plugin_scanner.guard.hook_review import hook_worker_native as native_module
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.store import GuardStore

_PAYLOAD = {
    "hook_event_name": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": {"command": "git status --short"},
}


def _edge() -> dict[str, Any]:
    return {
        "event_name": "PreToolUse",
        "harness": "codex",
        "result": {"decision": "allow"},
        "harness_response": {"policy_action": "allow"},
        "requires_approval": False,
        "recording_only_response": False,
        "exact_command_block": False,
        "containment_route": "none",
    }


@pytest.mark.parametrize(("direct_answer", "expected"), [(True, []), (False, ["native_resident"])])
def test_a_direct_lane_answer_is_not_counted_again_as_a_daemon_route(
    tmp_path: Any, monkeypatch: Any, direct_answer: bool, expected: list[str]
) -> None:
    worker = HookWorker(
        store=GuardStore(tmp_path / "guard-home"),
        wait_for_native_policy=False,
        publish_native_policy=False,
    )
    routes: list[object] = []
    monkeypatch.setattr(worker.metrics, "record_route", routes.append)
    monkeypatch.setattr(native_module, "native_or_daemon_edge", lambda *_a, **_k: (_edge(), direct_answer))
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker_native_review.native_recording_only_for_binding",
        lambda *_a, **_k: False,
    )
    try:
        response = worker._review_native_edge(
            payload=dict(_PAYLOAD),
            harness="codex",
            event_name="PreToolUse",
            default_harness="codex",
            home_dir=tmp_path / "home",
            guard_home=tmp_path / "guard-home",
            workspace=tmp_path / "workspace",
            deadline=time.monotonic() + 5,
            policy_snapshot={"generation": 1, "command_extensions_bound": True},
        )
    finally:
        worker.close()
    assert response.get("policy_action") == "allow"
    assert routes == expected
