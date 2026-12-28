"""Retain audit coverage for unauthorized native daemon requests."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from ci.guard_daemon_harness import GuardDaemonServer
from codex_plugin_scanner.guard.models import GuardApprovalRequest
from codex_plugin_scanner.guard.store import GuardStore


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.parametrize(
    ("method", "request_id", "route", "body", "recovery"),
    [
        ("GET", "req-auth", "resume", None, False),
        ("POST", "req-auth-post", "resume", {}, True),
        ("POST", "req-auth-approve", "approve", {"scope": "artifact", "reason": "reviewed"}, True),
        ("POST", "req-auth-block", "block", {"scope": "artifact", "reason": "reviewed"}, True),
        ("DELETE", "", "evidence", None, False),
    ],
)
def test_daemon_401_records_auth_audit(
    tmp_path: Path,
    method: str,
    request_id: str,
    route: str,
    body: dict[str, object] | None,
    recovery: bool,
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    if request_id:
        store.add_approval_request(
            GuardApprovalRequest(
                request_id=request_id,
                harness="codex",
                artifact_id=f"codex:project:{request_id}",
                artifact_name=request_id,
                artifact_hash=f"hash-{request_id}",
                policy_action="require-reapproval",
                recommended_scope="artifact",
                changed_fields=("args",),
                source_scope="project",
                config_path="/workspace/.codex/config.toml",
                workspace="/workspace",
                launch_target="echo fixture",
                review_command=f"hol-guard approvals approve {request_id}",
                approval_url=f"http://127.0.0.1/pending/{request_id}",
            ),
            "2026-05-19T10:00:00+00:00",
        )
    path = f"/v1/requests/{request_id}/{route}" if request_id else "/v1/evidence"
    daemon = GuardDaemonServer(store, host="127.0.0.1", port=0)
    try:
        daemon.start()
        request = urllib.request.Request(
            f"http://127.0.0.1:{daemon.port}{path}",
            method=method,
            data=json.dumps(body).encode("utf-8") if body is not None else None,
            headers={"Content-Type": "application/json"} if body is not None else {},
        )
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(request, timeout=15)
        assert error.value.code == 401
        with error.value:
            payload = json.loads(error.value.read().decode("utf-8"))
        assert payload["error"] == "unauthorized"
        if recovery:
            assert payload["recovery"]["code"] == "session_stale"
        else:
            assert "recovery" not in payload

        events = store.list_events(event_name="daemon.auth.unauthorized")
        assert len(events) == 1
        audit = events[0]["payload"]
        assert audit["method"] == method
        assert audit["path"] == path
        assert audit["has_guard_token"] is False
    finally:
        daemon.stop()
