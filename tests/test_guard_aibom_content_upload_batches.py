"""Batching and transport tests for AIBOM primary-content upload."""

from __future__ import annotations

import hashlib
import json
import urllib.error
from dataclasses import replace
from email.message import Message
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.aibom_content_upload import (
    GuardAibomPrimaryContentSource,
    upload_primary_content_sources,
)
from tests.support.cloud_json_request_transport import use_runner_transport


def _source(skills_root: Path, index: int) -> GuardAibomPrimaryContentSource:
    path = skills_root / "category" / f"skill-{index}" / "SKILL.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    body = f"# Skill {index}\n".encode()
    path.write_bytes(body)
    content_hash = f"sha256:{hashlib.sha256(body).hexdigest()}"
    return GuardAibomPrimaryContentSource(
        agent_id="hermes:local",
        allowed_root=skills_root,
        content_hash=content_hash,
        harness_id="hermes",
        item_id=f"hermes:skill:category:skill-{index}",
        item_kind="skill",
        mime_type="text/markdown; charset=utf-8",
        path=path,
        snapshot_id="hermes:snapshot:1",
        version_id=f"fingerprint-{index}",
    )


def test_primary_content_upload_batches_exact_bodies_and_item_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sources = tuple(_source(tmp_path / "skills", index) for index in range(101))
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
        if request.method == "GET":
            return {"enabled": True, "revision": "a" * 64}
        payload = json.loads(request.data)
        return {
            "storedCount": len(payload["items"]),
            "hashOnlyCount": 0,
            "failedCount": 0,
        }

    runner = SimpleNamespace(
        _guard_sync_request=guard_sync_request,
        _urlopen_json_with_timeout_retry=respond,
    )

    use_runner_transport(monkeypatch, runner)
    summary, _auth_context = upload_primary_content_sources(
        object(),
        runner,
        {"sync_url": "https://hol.test/api/v1/guard/events"},
        sources=sources,
        workspace_id="workspace-1",
    )

    assert summary == {
        "eligible": 101,
        "attempted": 101,
        "uploaded": 101,
        "stored": 101,
        "hash_only": 0,
        "failed": 0,
        "skipped": 0,
        "batches": 2,
    }
    assert [request.method for request in requests] == ["GET", "GET", "POST", "GET", "GET", "POST"]
    requests = [request for request in requests if request.method == "POST"]
    assert [len(json.loads(request.data)["items"]) for request in requests] == [100, 1]
    assert all(
        request.full_url.endswith("/api/guard/aibom/workspaces/workspace-1/content-upload") for request in requests
    )
    first_item = json.loads(requests[0].data)["items"][0]
    assert first_item["bodyBase64"] == "IyBTa2lsbCAwCg=="
    assert first_item["agentId"] == sources[0].agent_id
    assert first_item["contentHash"] == sources[0].content_hash
    assert first_item["snapshotId"] == sources[0].snapshot_id
    assert first_item["versionId"] == sources[0].version_id


def test_primary_content_upload_failure_is_nonfatal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = _source(tmp_path / "skills", 1)

    def fail(*_args, **_kwargs):
        raise urllib.error.HTTPError(
            url="https://hol.test/content-upload",
            code=404,
            msg="Not Found",
            hdrs=Message(),
            fp=None,
        )

    runner = SimpleNamespace(
        _guard_sync_request=lambda *_args, **kwargs: SimpleNamespace(data=kwargs["data"]),
        _urlopen_json_with_timeout_retry=fail,
    )

    use_runner_transport(monkeypatch, runner)
    summary, _auth_context = upload_primary_content_sources(
        object(),
        runner,
        {"sync_url": "https://hol.test/api/v1/guard/events"},
        sources=(source,),
        workspace_id="workspace-1",
    )

    assert summary["attempted"] == 0
    assert summary["uploaded"] == 0
    assert summary["failed"] == 1
    assert summary["reason"] == "endpoint_unavailable"


def test_primary_content_upload_accounts_for_partial_batch_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sources = tuple(_source(tmp_path / "skills", index) for index in range(2))
    runner = SimpleNamespace(
        _guard_sync_request=lambda *_args, **kwargs: SimpleNamespace(data=kwargs["data"]),
        _urlopen_json_with_timeout_retry=lambda **kwargs: (
            {"enabled": True, "revision": "a" * 64}
            if kwargs["request"].data is None
            else {
                "storedCount": 1,
                "hashOnlyCount": 0,
                "failedCount": 1,
            }
        ),
    )

    use_runner_transport(monkeypatch, runner)
    summary, _auth_context = upload_primary_content_sources(
        object(),
        runner,
        {"sync_url": "https://hol.test/api/v1/guard/events"},
        sources=sources,
        workspace_id="workspace-1",
    )

    assert summary["attempted"] == 2
    assert summary["uploaded"] == 1
    assert summary["stored"] == 1
    assert summary["hash_only"] == 0
    assert summary["failed"] == 1


def test_primary_content_upload_skips_changed_body(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = _source(tmp_path / "skills", 1)
    source.path.write_text("changed after snapshot\n", encoding="utf-8")
    runner = SimpleNamespace(
        _guard_sync_request=lambda *_args, **_kwargs: None,
        _urlopen_json_with_timeout_retry=lambda **_kwargs: {"enabled": True, "revision": "a" * 64},
    )

    use_runner_transport(monkeypatch, runner)
    summary, _auth_context = upload_primary_content_sources(
        object(),
        runner,
        {"sync_url": "https://hol.test/api/v1/guard/events"},
        sources=(source,),
        workspace_id="workspace-1",
    )

    assert summary["eligible"] == 1
    assert summary["attempted"] == 0
    assert summary["skipped"] == 1


def test_primary_content_upload_accepts_an_empty_primary_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = _source(tmp_path / "skills", 1)
    source.path.write_bytes(b"")
    source = replace(
        source,
        content_hash=f"sha256:{hashlib.sha256(b'').hexdigest()}",
    )
    runner = SimpleNamespace(
        _guard_sync_request=lambda *_args, **kwargs: SimpleNamespace(data=kwargs["data"]),
        _urlopen_json_with_timeout_retry=lambda **kwargs: (
            {"enabled": True, "revision": "a" * 64}
            if kwargs["request"].data is None
            else {
                "storedCount": 1,
                "hashOnlyCount": 0,
                "failedCount": 0,
            }
        ),
    )

    use_runner_transport(monkeypatch, runner)
    summary, _auth_context = upload_primary_content_sources(
        object(),
        runner,
        {"sync_url": "https://hol.test/api/v1/guard/events"},
        sources=(source,),
        workspace_id="workspace-1",
    )

    assert summary["attempted"] == 1
    assert summary["stored"] == 1
    assert summary["failed"] == 0


@pytest.mark.parametrize("answer", [{"enabled": False}, {}, {"enabled": "true"}, {"enabled": True}])
def test_permission_required_before_reading_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: dict[str, object]
) -> None:
    from codex_plugin_scanner.guard import aibom_content_upload
    from codex_plugin_scanner.guard.runtime import cloud_bundle_sync

    def check(_context, *, body, **_kwargs):
        assert body is None
        return answer

    monkeypatch.setattr(cloud_bundle_sync, "cloud_json_request", check)
    monkeypatch.setattr(aibom_content_upload, "_prepared_upload_item", lambda *_: pytest.fail("unexpected read"))
    summary, _ = upload_primary_content_sources(
        object(),
        object(),
        {"sync_url": "https://fixture.invalid/sync"},
        sources=(_source(tmp_path, 1),),
        workspace_id="workspace-1",
    )
    assert summary["attempted"] == summary["stored"] == 0
    assert summary["reason"] == ("capture_disabled" if answer.get("enabled") is False else "invalid_response")


def test_permission_withdrawn_during_refresh_does_not_resend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import aibom_content_upload
    from codex_plugin_scanner.guard.runtime import cloud_bundle_sync

    requests = []
    identity = {"sync_url": "https://fixture.invalid/sync"}

    def send(context, *, url, body, **_kwargs):
        requests.append(body is not None)
        if body is None:
            return {"enabled": context is identity, "revision": "a" * 64}
        if context is not identity:
            pytest.fail("resent after withdrawal")
        raise urllib.error.HTTPError(url, 401, "expired", Message(), None)

    monkeypatch.setattr(cloud_bundle_sync, "cloud_json_request", send)
    monkeypatch.setattr(aibom_content_upload, "_prepared_upload_item", lambda _: ({"itemId": "one"}, 1))
    runner = SimpleNamespace(_resolve_guard_sync_auth_context=lambda *_args, **_kwargs: identity.copy())
    summary, _ = upload_primary_content_sources(
        object(),
        runner,
        identity,
        sources=(_source(tmp_path, 1),),
        workspace_id="workspace-1",
    )
    assert requests == [False, False, True, False]
    assert summary["reason"] == "capture_disabled"
    assert summary["stored"] == 0
    assert summary["failed"] == summary["eligible"] == 0
    assert summary["skipped"] == 1


def test_withdrawal_after_a_batch_stops_the_next_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import aibom_content_upload
    from codex_plugin_scanner.guard.runtime import cloud_bundle_sync

    sources = tuple(_source(tmp_path, index) for index in range(4))
    prepared = []
    stored = False

    def prepare(source):
        prepared.append(source)
        return {"itemId": source.item_id}, 1

    def send(context, *, body, **kwargs):
        nonlocal stored
        if body is None:
            return {"enabled": not stored, "revision": "a" * 64}
        assert not stored
        stored = True
        return {"storedCount": 1, "hashOnlyCount": 0, "failedCount": 0}

    monkeypatch.setattr(aibom_content_upload, "_MAX_CONTENT_ITEMS_PER_BATCH", 1)
    monkeypatch.setattr(aibom_content_upload, "_prepared_upload_item", prepare)
    monkeypatch.setattr(cloud_bundle_sync, "cloud_json_request", send)
    summary, _ = upload_primary_content_sources(
        object(),
        SimpleNamespace(),
        {"sync_url": "https://hol.test/api/v1/guard/events"},
        sources=sources,
        workspace_id="workspace-1",
    )
    assert prepared == [sources[0]]
    assert summary["eligible"] == summary["stored"] == 1
    assert summary["skipped"] == 3
    assert summary["failed"] == 0
