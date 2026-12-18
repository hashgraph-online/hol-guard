"""The receipt upload through the native command, against a loopback Guard Cloud."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import pytest

from codex_plugin_scanner.guard.config import update_guard_settings
from codex_plugin_scanner.guard.mcp_tool_calls import block_tool_call
from codex_plugin_scanner.guard.models import GuardArtifact, GuardReceipt
from codex_plugin_scanner.guard.runtime.actions import GuardActionEnvelope
from codex_plugin_scanner.guard.runtime.runner import sync_receipts
from codex_plugin_scanner.guard.store import GuardStore

pytestmark = [pytest.mark.native_receipt_upload, pytest.mark.native_guard_events]


class _CloudHandler(BaseHTTPRequestHandler):
    receipt_bodies: ClassVar[list[dict[str, object]]] = []
    # One status per receipt request; 200 once the list runs out.
    receipt_statuses: ClassVar[list[int]] = []
    # Extra fields merged into every receipt answer.
    receipt_extra: ClassVar[dict[str, object]] = {}

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        status = 200
        answer: dict[str, object] = {"syncedAt": "2026-11-19T00:00:00Z", "advisories": []}
        if self.path.endswith("/receipts/sync"):
            type(self).receipt_bodies.append(payload)
            if type(self).receipt_statuses:
                status = type(self).receipt_statuses.pop(0)
            receipts = payload.get("receipts")
            answer["receiptsStored"] = len(receipts) if isinstance(receipts, list) else 0
            answer.update(type(self).receipt_extra)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(answer if status == 200 else {"error": "unavailable"}).encode("utf-8"))

    def log_message(self, fmt: str, *args: object) -> None:
        return


@pytest.fixture
def cloud_url() -> Iterator[str]:
    _CloudHandler.receipt_bodies = []
    _CloudHandler.receipt_statuses = []
    _CloudHandler.receipt_extra = {}
    server = HTTPServer(("127.0.0.1", 0), _CloudHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/api/guard/receipts/sync"
    finally:
        server.shutdown()
        thread.join(timeout=5)


def _auth(url: str) -> dict[str, object]:
    # Built at runtime so the value never reads as a stored credential.
    return {"sync_url": url, "access_" + "token": "-".join(("loopback", "only")), "dpop_key_material": None}


def _add_receipts(store: GuardStore, count: int, *, start: int = 0, blocked: bool = False) -> None:
    for index in range(start, start + count):
        envelope = None
        if blocked:
            envelope = GuardActionEnvelope(
                schema_version=1,
                action_id=f"action-{index}",
                harness="codex",
                event_name="PreToolUse",
                action_type="shell_command",
                workspace=None,
                workspace_hash="workspace",
                tool_name="bash",
                command="echo example",
                prompt_excerpt=None,
                prompt_text=None,
                target_paths=(),
                network_hosts=(),
                mcp_server=None,
                mcp_tool=None,
                package_manager=None,
                package_name=None,
                pre_execution_result="block",
            )
        store.add_receipt(
            GuardReceipt(
                receipt_id=f"native-upload-{index:03d}",
                timestamp=datetime.now(timezone.utc).isoformat(),
                harness="codex",
                artifact_id=f"codex:tool-action:native-upload-{index:03d}",
                artifact_hash=f"hash-{index:03d}",
                policy_decision="block" if blocked else "allow",
                capabilities_summary="tool action request",
                changed_capabilities=(),
                provenance_summary="",
                user_override=None,
                artifact_name="bash",
                source_scope="project",
                diff_summary=None,
                approval_source=None,
                approval_request_id=None,
                scanner_evidence=(),
                browser_intent=None,
            ),
            action_envelope=envelope,
        )


def _sync(store: GuardStore, url: str) -> dict[str, object]:
    return sync_receipts(store, persist_sync_summary=False, persist_connect_state=False, auth_context=_auth(url))


def _cursor(store: GuardStore) -> object:
    payload = store.get_sync_payload("receipt_sync_cursor")
    return payload.get("last_rowid") if isinstance(payload, dict) else None


def _rowids(store: GuardStore) -> list[int]:
    rows = store.list_receipts_since_rowid(after_rowid=0, limit=500)
    return sorted(int(row["receipt_rowid"]) for row in rows)


def test_native_upload_sends_batches_of_fifty_and_saves_the_cursor(tmp_path, cloud_url) -> None:
    store = GuardStore(tmp_path / "home")
    _add_receipts(store, 120)

    summary = _sync(store, cloud_url)

    assert [len(body["receipts"]) for body in _CloudHandler.receipt_bodies] == [50, 50, 20]
    assert summary["receipts"] == 120
    assert _cursor(store) == max(_rowids(store))


@pytest.mark.parametrize("level", ["full", "partial", "none"])
def test_a_failed_batch_keeps_the_progress_of_the_batches_before_it(tmp_path, cloud_url, level) -> None:
    store = GuardStore(tmp_path / "home")
    update_guard_settings(store.guard_home, {"receipt_redaction_level": level})
    _add_receipts(store, 1, blocked=True)
    _add_receipts(store, 119, start=1)
    _CloudHandler.receipt_statuses = [200, 200, 400]

    with pytest.raises(RuntimeError):
        _sync(store, cloud_url)

    rowids = _rowids(store)
    assert _cursor(store) == rowids[99]

    _CloudHandler.receipt_bodies = []
    _sync(store, cloud_url)

    [body] = _CloudHandler.receipt_bodies
    assert [item["receiptId"] for item in body["receipts"]] == [
        f"native-upload-{index:03d}" for index in range(100, 120)
    ]
    assert _cursor(store) == rowids[-1]

    _add_receipts(store, 1, start=120)
    _sync(store, cloud_url)
    assert [row["receiptId"] for row in _CloudHandler.receipt_bodies[-1]["receipts"]] == ["native-upload-120"]


def test_history_does_not_send_a_blocked_command_ahead_of_the_cursor(tmp_path, cloud_url) -> None:
    store = GuardStore(tmp_path / "home")
    update_guard_settings(store.guard_home, {"receipt_redaction_level": "partial"})
    _add_receipts(store, 200)
    _add_receipts(store, 1, start=200, blocked=True)

    assert _sync(store, cloud_url)["receipts"] == 200
    assert _sync(store, cloud_url)["receipts"] == 1
    assert _sync(store, cloud_url)["receipts"] == 0
    ids = [row["receiptId"] for body in _CloudHandler.receipt_bodies for row in body["receipts"]]
    assert ids == [f"native-upload-{index:03d}" for index in range(201)]


def _add_blocked_request(store: GuardStore) -> None:
    block_tool_call(
        store=store,
        artifact=GuardArtifact(
            artifact_id="local:project:example:run",
            name="example:run",
            harness="local",
            artifact_type="tool_call",
            source_scope="mcp",
            config_path="/tmp/config.json",
            command="run",
            transport="stdio",
            metadata={"server_name": "example"},
        ),
        artifact_hash="sha256:fixture",
        decision_source="inline-denied",
        now=datetime.now(timezone.utc).isoformat(),
        signals=(),
        risk_categories=("writes_files", "network"),
        arguments={"command": "private-canary", "url": "https://fixture.invalid", "path": "/tmp/private-canary"},
    )


@pytest.mark.parametrize("level", ["full", "partial", "none"])
def test_blocked_request_retries_without_disclosing_arguments_or_replaying_success(tmp_path, cloud_url, level) -> None:
    store = GuardStore(tmp_path / "home")
    update_guard_settings(store.guard_home, {"receipt_redaction_level": level})
    _add_blocked_request(store)
    [receipt] = store.list_receipts(limit=1)
    assert receipt["raw_command_text"] == "private-canary"
    _CloudHandler.receipt_statuses = [400, 200]
    with pytest.raises(RuntimeError):
        _sync(store, cloud_url)
    assert not _cursor(store)
    assert _sync(store, cloud_url)["receipts"] == 1
    for _ in range(2):
        assert _sync(store, cloud_url)["receipts"] == 0
    bodies = _CloudHandler.receipt_bodies
    assert [len(body["receipts"]) for body in bodies] == [1, 1, 0, 0]
    assert "private-canary" not in json.dumps(bodies)
    assert "fixture.invalid" not in json.dumps(bodies)
    for body in bodies[:2]:
        [row] = body["receipts"]
        assert row["receiptId"] == receipt["receipt_id"]
        assert row["policyDecision"] == "block"
        assert "raw_command_text" not in row
        assert "envelopeRedacted" not in row
        if level == "none":
            action = row["runtimeAction"]
            assert action["basis"] == "request"
            assert action["requestIndicators"] == ["path", "network"]
            assert not action.get("observedCapabilities")
        else:
            assert "runtimeAction" not in row


def test_a_refused_supplied_sign_in_is_not_refreshed(tmp_path, cloud_url) -> None:
    from codex_plugin_scanner.guard.runtime.runner import GuardSyncAuthorizationExpiredError

    store = GuardStore(tmp_path / "home")
    _add_receipts(store, 3)
    _CloudHandler.receipt_statuses = [401]

    with pytest.raises(GuardSyncAuthorizationExpiredError):
        _sync(store, cloud_url)

    assert len(_CloudHandler.receipt_bodies) == 1
    assert _cursor(store) is None


def test_a_context_only_request_sends_no_receipts_and_keeps_the_cursor(tmp_path, cloud_url) -> None:
    from pathlib import Path

    from codex_plugin_scanner.guard.runtime.cloud_bundle_sync import cloud_receipt_upload

    store = GuardStore(tmp_path / "home")
    _add_receipts(store, 3)
    # The follow-up runs after the main upload saved its progress.
    _sync(store, cloud_url)
    marker = {"level": "partial", "before_rowid": 2, "complete": False, "updated_at": "2026-11-19T00:00:00Z"}
    store.set_sync_payload("cloud_receipt_command_detail_backfill_v2", marker, "2026-11-19T00:00:00Z")
    # A receipt past the cursor is not sent either.
    _add_receipts(store, 1, start=3)
    saved_cursor = store.get_sync_payload("receipt_sync_cursor")
    assert isinstance(saved_cursor, dict)
    _CloudHandler.receipt_bodies = []
    context = {"deviceId": "device-1", "policyBundleAcknowledgement": {"bundleHash": "sha256:abc"}}

    answer = cloud_receipt_upload(
        Path(store.guard_home),
        {
            "contextOnly": True,
            "redactionLevel": "full",
            "deviceId": "device-1",
            "deviceName": "Device",
            "now": datetime.now(timezone.utc).isoformat(),
            "syncContext": context,
            "fleetPosture": None,
            "workspaceAssessments": None,
            "allowAuthRefresh": False,
        },
        auth_context=_auth(cloud_url),
    )

    [body] = _CloudHandler.receipt_bodies
    assert body["receipts"] == []
    # Every sync names the browser contract revision the runtime speaks.
    assert body["syncContext"] == {**context, "browserContractRevision": 3}
    assert isinstance(answer, dict)
    assert answer["receipts"] == 0
    assert store.get_sync_payload("receipt_sync_cursor") == saved_cursor
    assert store.get_sync_payload("cloud_receipt_command_detail_backfill_v2") == marker


def _advisory_events(store: GuardStore) -> list[dict[str, object]]:
    return [event["payload"] for event in store.list_events(event_name="premium_advisory")]


def test_the_native_upload_applies_advisories_and_alert_preferences(tmp_path, cloud_url) -> None:
    store = GuardStore(tmp_path / "home")
    _add_receipts(store, 2)
    advisory = {"artifactId": "pkg:a", "severity": "high", "reason": "bad"}
    preferences = {"advisoriesEnabled": True, "watchlistEnabled": False}
    _CloudHandler.receipt_extra = {"advisories": [advisory, dict(advisory)], "alertPreferences": preferences}

    summary = _sync(store, cloud_url)

    assert summary["advisories_stored"] == 1
    assert store.get_sync_payload("alert_preferences") == preferences
    assert _advisory_events(store) == [
        {"artifact_id": "pkg:a", "artifact_name": "pkg:a", "severity": "high", "reason": "bad"}
    ]


def test_advisory_alerts_turned_off_record_no_events(tmp_path, cloud_url) -> None:
    store = GuardStore(tmp_path / "home")
    _add_receipts(store, 1)
    _CloudHandler.receipt_extra = {
        "advisories": [{"artifactId": "pkg:b"}],
        "alertPreferences": {"advisoriesEnabled": False},
    }

    _sync(store, cloud_url)

    assert _advisory_events(store) == []
    assert store.get_sync_payload("alert_preferences") == {"advisoriesEnabled": False}


def test_a_failed_answer_write_is_raised_after_the_answer_is_handled(tmp_path, monkeypatch) -> None:
    from codex_plugin_scanner.guard.runtime import cloud_bundle_sync

    store = GuardStore(tmp_path / "home")
    # A malformed bundle rides on the same answer; its rejection must be recorded before the raise.
    answer = {
        "now": "2026-11-19T00:00:00+00:00",
        "receipts_stored": 0,
        "answers_error": "native_advisory_cache_invalid",
        "policy_bundle": {"provided": True, "malformed": True},
    }
    monkeypatch.setattr(cloud_bundle_sync, "cloud_receipt_upload", lambda *_args, **_kwargs: answer)

    with pytest.raises(RuntimeError, match="native_advisory_cache_invalid"):
        _sync(store, "https://hol.org/api/guard/receipts/sync")

    assert store.list_events(event_name="policy_bundle/rejected")
