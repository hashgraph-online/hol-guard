from __future__ import annotations

import base64
import json
from email.message import Message
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import aibom_cli
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.store import GuardStore
from tests.support import cloud_sync_transport


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


@pytest.mark.parametrize("content_status", ["accepted", "missing_endpoint", "disabled", "withdrawn"])
def test_sync_uploads_exact_primary_hermes_content_after_legacy_ack(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    content_status: str,
) -> None:
    import urllib.error

    from codex_plugin_scanner.guard import native_harness_ops as harness_ops
    from codex_plugin_scanner.guard.runtime import runner_native_sync

    home = tmp_path / "home"
    workspace = tmp_path / "workspace"
    skill_body = b"---\nname: deploy\n---\n# Deploy\n"
    instruction_body = b"# Workspace instructions\n"
    skill_dir = home / ".hermes" / "skills" / "dev" / "deploy"
    _write_text(skill_dir / "SKILL.md", skill_body.decode())
    _write_text(skill_dir / "references" / "agent_install_commands.md", "Supplementary notes.\n")
    _write_text(workspace / "AGENTS.md", instruction_body.decode())
    context = HarnessContext(home_dir=home, workspace_dir=workspace, guard_home=tmp_path / "guard")
    store = GuardStore(context.guard_home)
    monkeypatch.setattr(store, "get_cloud_workspace_id", lambda: "workspace-1")
    monkeypatch.setenv("GUARD_AIBOM_TRUST_ATTESTATION_V2", "0")
    monkeypatch.setattr(
        aibom_cli,
        "detect_all",
        lambda _context: (harness_ops.detect("hermes", context),),
    )
    requests: list[SimpleNamespace] = []

    def guard_sync_request(_auth_context, *, request_url, method, data, extra_headers):
        request = SimpleNamespace(data=data, full_url=request_url, method=method)
        requests.append(request)
        if method == "POST" and request_url.endswith("/content-upload"):
            assert extra_headers == {"X-Guard-Capture-Revision": "a" * 64}
        else:
            assert extra_headers is None
        return request

    def respond(*, request, **_kwargs):
        if request.full_url.endswith("/api/v1/guard/events"):
            # Older compatible portals may report aggregate acceptance without statuses.
            return {"accepted": 1, "rejected": 0}
        if content_status == "missing_endpoint":
            raise urllib.error.HTTPError(
                url=request.full_url,
                code=404,
                msg="Not Found",
                hdrs=Message(),
                fp=None,
            )
        if request.method == "GET":
            checks = sum(r.method == "GET" and r.full_url.endswith("/content-upload") for r in requests)
            enabled = content_status == "accepted" or (content_status == "withdrawn" and checks == 1)
            return {"enabled": enabled, "revision": "a" * 64}
        payload = json.loads(request.data)
        return {
            "storedCount": len(payload["items"]),
            "hashOnlyCount": 0,
            "failedCount": 0,
        }

    monkeypatch.setattr(runner_native_sync, "guard_events_sync_url", lambda url: url)
    monkeypatch.setattr(cloud_sync_transport, "_guard_sync_request", guard_sync_request)
    monkeypatch.setattr(cloud_sync_transport, "_urlopen_json_with_timeout_retry", respond)

    summary = aibom_cli.sync_aibom_snapshots(
        store,
        context,
        generated_at="2026-07-10T00:00:00+00:00",
        auth_context={"sync_url": "https://hol.test/api/v1/guard/events"},
    )

    assert summary["synced"] is (content_status != "missing_endpoint")
    upload_summary = summary["content_upload"]
    assert isinstance(upload_summary, dict)
    content_requests = [
        request for request in requests if request.method == "POST" and request.full_url.endswith("/content-upload")
    ]
    if content_status in {"disabled", "withdrawn"}:
        assert upload_summary["eligible"] == upload_summary["failed"] == 0
        assert summary["content_upload_complete"] is True
        assert not content_requests
        assert upload_summary["skipped"] == 2
        assert upload_summary["stored"] == 0
        assert upload_summary["reason"] == "capture_disabled"
        return
    assert upload_summary["eligible"] == 2
    assert len(content_requests) == (1 if content_status == "accepted" else 0)
    if content_status == "missing_endpoint":
        assert summary["synced"] is False
        assert summary["partial"] is True
        assert summary["reason"] == "content_upload_incomplete"
        assert summary["content_upload_complete"] is False
        assert upload_summary["failed"] == 2
        assert upload_summary["reason"] == "endpoint_unavailable"
        return

    assert summary["content_upload_complete"] is True
    assert upload_summary["uploaded"] == 2
    assert upload_summary["stored"] == 2
    assert upload_summary["hash_only"] == 0
    content_payload = json.loads(content_requests[0].data)
    assert set(content_payload) == {"items"}
    uploaded_bodies = {base64.b64decode(item["bodyBase64"]) for item in content_payload["items"]}
    assert uploaded_bodies == {skill_body, instruction_body}
    assert all(str(item["contentHash"]).startswith("sha256:") for item in content_payload["items"])
