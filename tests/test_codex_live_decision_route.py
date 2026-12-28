"""The resident library call behind ``POST /v1/requests/<id>/live-decision``.

The waiting Codex hook bridge posts the exact hook input here once the
request is resolved. Without this call the native daemon answered 404 and
the bridge printed the original deny, so an approved command never ran.
"""

from __future__ import annotations

import hmac
import http.client
import json
import sqlite3
import time
import urllib.error
import urllib.request
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest

from ci.guard_daemon_harness import GuardDaemonServer
from codex_plugin_scanner.guard.config import update_guard_settings
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.library_call_deadline import LIBRARY_CALL_DEADLINE
from codex_plugin_scanner.guard.library_calls import REGISTRY, LibraryCallError, run_library_call
from codex_plugin_scanner.guard.live_process_identity import (
    CODEX_BROWSER_WAIT_PROCESS_KEY,
    CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY,
    current_process_identity,
)
from codex_plugin_scanner.guard.routes import hook_calls
from codex_plugin_scanner.guard.store import GuardStore
from tests.test_codex_live_decision import _seed_resolved_request
from tests.test_native_review_codex_live_wait import _allow_once


@pytest.fixture
def resident_servers() -> Iterator[None]:
    yield
    with hook_calls._SERVERS_LOCK:
        servers = list(hook_calls._SERVERS.values())
        hook_calls._SERVERS.clear()
    for server in servers:
        worker = server.__dict__.get("hook_worker")
        if worker is not None:
            worker.close()
        server.server_close()


def _call(guard_home: Path, args: Mapping[str, object]) -> dict[str, object]:
    request = json.dumps({"call": "hook.codex_live_decision", "args": args}).encode("utf-8")
    return run_library_call(guard_home, request)


def test_the_call_is_registered() -> None:
    assert REGISTRY["hook.codex_live_decision"] is hook_calls.codex_live_decision


def test_malformed_arguments_are_refused(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard"
    for args in ({"request_id": "r-1"}, {"request_id": "", "payload": {}}):
        error = _call(guard_home, args)["error"]
        assert isinstance(error, Mapping)
        assert error["message"] == "invalid_arguments"


@pytest.mark.parametrize("projected_worker", [False, True])
def test_prepared_route_uses_bound_facts_without_preparing_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, resident_servers: None, projected_worker: bool
) -> None:
    request_id = "request-edge-prepared-block"
    store, _ = _seed_resolved_request(tmp_path, request_id=request_id, action="block", with_exact_allow=False)
    request = store.get_approval_request(request_id)

    from codex_plugin_scanner.guard.native_daemon_manage import ensure_guard_daemon_auth_token

    daemon_auth = ensure_guard_daemon_auth_token(store.guard_home)

    def authenticated(args: dict[str, object]) -> dict[str, object]:
        message = json.dumps(args)
        sig = hmac.digest(daemon_auth.encode(), b"hol-guard:codex-live-prepared:v1\0" + message.encode(), "sha256")
        return {"message": message, "signature": sig.hex()}

    def unexpected_prepare(*_args: object, **_kwargs: object) -> None:
        pytest.fail("The continuation repeated authority preparation")

    review_calls = 0
    review_deadline = None
    fresh_review: dict[str, object] = {"decision": "block"}
    permission_repairs: list[GuardStore] = []
    store_effects = hook_calls._codex_live_store_effects
    repair_permissions = GuardStore._repair_store_permissions

    def record_repair(target: GuardStore) -> None:
        permission_repairs.append(target)
        repair_permissions(target)

    def record_store_effects(*args, permissions_repaired=False):
        with monkeypatch.context() as effects:
            effects.setattr(GuardStore, "_repair_store_permissions", record_repair)
            return store_effects(*args, permissions_repaired=permissions_repaired)

    def review_once(*_args: object, **kwargs: object) -> dict[str, object]:
        nonlocal review_calls, review_deadline
        review_calls += 1
        review_deadline = kwargs["deadline"]
        assert kwargs["payload"] == hook_payload
        assert kwargs["event_name"] == ("PreToolUse" if projected_worker else None)
        assert kwargs["worker_route"] == ("hook_review" if projected_worker else None)
        assert kwargs["workspace"] == (tmp_path if projected_worker else None)
        assert kwargs["workspace_policy_observed"] is projected_worker
        return fresh_review

    monkeypatch.setattr(GuardStore, "prepare_codex_live_decision", unexpected_prepare)
    monkeypatch.setattr(HookWorker, "review_http_payload", review_once)
    hook_payload = {"hook_event_name": "PreToolUse"}
    raw = {"hook_input": json.dumps(hook_payload)}
    args: dict[str, object] = {
        "home_dir": str(tmp_path),
        "request_id": request_id,
        "payload": raw,
        "now": "2026-01-01T00:00:00.000000+00:00",
        "original": {"home_dir": str(tmp_path)},
        "prepared": {"request": request, "previous": None, "authority_resolved": False},
        "projected_review": {
            "workspace": str(tmp_path) if projected_worker else None,
            "claimed_saved_allow_hash": None,
            "claimed_approval_request_id": request_id,
        },
    }
    probe = authenticated({"home_dir": str(tmp_path), "probe": True})
    assert hook_calls.codex_live_prepared(store, probe)["prepared_protocol"] == 1
    monkeypatch.setattr(hook_calls, "_codex_live_store_effects", record_store_effects)
    for malformed in (
        {**probe, "signature": str(probe["signature"]).upper()},
        {**probe, "message": str(probe["message"]) + " "},
        authenticated({"store_effects": True, "outbox_generation": True}),
        authenticated({"store_effects": True, "failure": "unknown"}),
        authenticated({**args, "worker_step": "settle"}),
        authenticated({**args, "worker_step": "review", "fresh_review": None}),
        authenticated({**args, "original": {"home_dir": "different"}}),
        authenticated(
            {
                **args,
                "projected_review": {
                    "workspace": None,
                    "claimed_saved_allow_hash": "claim",
                    "claimed_approval_request_id": "other-request",
                },
            }
        ),
    ):
        with pytest.raises(LibraryCallError, match="invalid_arguments"):
            hook_calls.codex_live_prepared(store, malformed)
    assert permission_repairs == []
    continuation = authenticated(args)
    request_bytes = json.dumps(
        {"call": "hook.codex_live_prepared", "args": {**continuation, "signature": "0" * 64}}
    ).encode()
    error = run_library_call(store.guard_home, request_bytes)["error"]
    assert isinstance(error, Mapping)
    assert error["message"] == "invalid_arguments"
    review_payload = (
        {
            "projected_hook_payload": ["d", "hook_event_name", "PreToolUse"],
            "event_name": "PreToolUse",
            "worker_route": "hook_review",
            "review_budget_ms": 750,
            "workspace_policy_observed": True,
            "store_permissions_repaired": True,
        }
        if projected_worker
        else raw
    )
    if projected_worker:
        for invalid in (
            {"event_name": "PostToolUse"},
            {"worker_route": "record_only"},
            {"review_budget_ms": True},
            {"review_budget_ms": 1451},
            {"review_budget_ms": 0},
            {"projected_hook_payload": {}},
        ):
            # A raw input alongside a bad projection must not trigger a second interpretation.
            malformed = authenticated(
                {
                    **args,
                    "payload": {**raw, **review_payload, **invalid},
                    "review_only": True,
                }
            )
            with pytest.raises(LibraryCallError, match="invalid_arguments"):
                hook_calls.codex_live_prepared(store, malformed)
        assert review_calls == 0
        assert permission_repairs == []
    review_args = authenticated(
        {
            **args,
            "payload": review_payload,
            "worker_step": "review",
            "prepared": {"authority_resolved": False},
            "review_only": True,
        }
    )
    started = time.monotonic()
    reviewed = hook_calls.codex_live_prepared(store, review_args)
    budget = 0.75 if projected_worker else 1.45
    assert isinstance(review_deadline, float)
    assert started + budget <= review_deadline <= time.monotonic() + budget
    assert reviewed == {"fresh_review": fresh_review}
    assert permission_repairs == ([] if projected_worker else [store])
    if projected_worker:
        started = time.monotonic()
        deadline = started + 0.25
        reset = LIBRARY_CALL_DEADLINE.set(deadline)
        try:
            assert hook_calls.codex_live_prepared(store, review_args) == reviewed
            assert time.monotonic() < deadline
            assert review_deadline == deadline
        finally:
            LIBRARY_CALL_DEADLINE.reset(reset)
        reset = LIBRARY_CALL_DEADLINE.set(started)
        try:
            assert hook_calls.codex_live_prepared(store, review_args) == {"fresh_review": None}
        finally:
            LIBRARY_CALL_DEADLINE.reset(reset)
    resume = store.get_request_resume(request_id)
    assert resume is not None
    assert resume["status"] == "pending"
    reply = hook_calls.codex_live_prepared(store, authenticated({**args, **reviewed}))
    assert review_calls == (2 if projected_worker else 1)
    assert reply["status"] == 200
    body = reply["body"]
    assert isinstance(body, Mapping)
    assert body["completed"] is True
    assert body["action"] == "block"


def test_native_live_decision_completes_and_replays_a_block_without_the_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    request_id = "request-native-terminal-block"
    store, _ = _seed_resolved_request(tmp_path, request_id=request_id, action="block", with_exact_allow=False)

    def unexpected_call(*_args: object) -> dict[str, object]:
        return {"status": 503, "body": {"error": "unexpected_worker_call"}, "no_store": True}

    monkeypatch.setitem(REGISTRY, "hook.codex_live_decision", unexpected_call)
    daemon = GuardDaemonServer(store, host="127.0.0.1", port=0)
    daemon.start()
    try:
        request = urllib.request.Request(
            f"http://127.0.0.1:{daemon.port}/v1/requests/{request_id}/live-decision",
            data=b"{}",
            headers={
                "Content-Type": "application/json",
                "X-Guard-Token": daemon.auth_token,
            },
            method="POST",
        )
        for replayed in (False, True):
            with urllib.request.urlopen(request, timeout=5) as response:
                assert response.status == 200
                body = json.load(response)
            assert body["action"] == "block"
            assert body["completed"] is True
            assert body["replayed"] is replayed
        resume = store.get_request_resume(request_id)
        assert resume is not None
        assert resume["status"] == "skipped"
    finally:
        daemon.stop()


def test_native_live_decision_leaves_a_resolved_allow_for_fresh_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    request_id = "request-native-fresh-review"
    store, _ = _seed_resolved_request(tmp_path, request_id=request_id, action="allow", with_exact_allow=True)
    payload = {
        "hook_input": '{"hook_event_name":"PreToolUse"}',
        "live_input_context": {"home_dir": "public fixture value"},
    }
    calls: list[Mapping[str, object]] = []

    def review(_store: GuardStore, args: Mapping[str, object]) -> dict[str, object]:
        calls.append(args)
        return {"status": 409, "body": {"completed": False, "error": "fresh_review_fixture"}, "no_store": False}

    monkeypatch.setitem(REGISTRY, "hook.codex_live_decision", review)
    monkeypatch.delitem(REGISTRY, "hook.codex_live_prepared")
    daemon = GuardDaemonServer(
        store,
        host="127.0.0.1",
        port=0,
        home_dir=tmp_path,
        environment={"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)},
    )
    daemon.start()
    try:
        request = urllib.request.Request(
            f"http://127.0.0.1:{daemon.port}/v1/requests/{request_id}/live-decision",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "X-Guard-Token": daemon.auth_token},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(request, timeout=5)
        assert refused.value.code == 409
        with refused.value as response:
            assert json.load(response) == {"completed": False, "error": "fresh_review_fixture"}
        assert len(calls) == 1
        assert calls[0]["request_id"] == request_id
        assert calls[0]["payload"] == payload
        context = calls[0]["live_input_context"]
        assert isinstance(context, Mapping)
        assert context["home_dir"] == str(tmp_path)
        assert "hook_input" not in context
        resume = store.get_request_resume(request_id)
        assert resume is not None
        assert resume["status"] == "pending"
    finally:
        daemon.stop()


@pytest.mark.parametrize(
    ("hook_input", "native_http"),
    [
        ("approved", False),
        ("changed-command", False),
        ("changed-session", False),
        ("approved", True),
        ("changed-command", True),
        ("changed-session", True),
        ("witness-retry", True),
    ],
)
def test_live_decision_releases_only_the_approved_codex_action(
    live_hook_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    resident_servers: None,
    hook_input: str,
    native_http: bool,
) -> None:
    home = live_hook_root / "home"
    workspace = home / "workspace"
    workspace.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    store = GuardStore(home / ".hol-guard")
    update_guard_settings(store.guard_home, {"blocked_request_mode": "ask"})
    scratch = workspace / "sandbox-dir"
    scratch.mkdir()
    (scratch / "notes.txt").write_text("disposable maintenance fixture\n", encoding="utf-8")
    payload: dict[str, object] = {
        "hook_event_name": "PreToolUse",
        "session_id": "codex-live-decision-route",
        "tool_use_id": "call-first",
        "tool_name": "Bash",
        "tool_input": {"command": f"rm -rf {scratch}"},
        "cwd": str(workspace),
        CODEX_BROWSER_WAIT_PROCESS_KEY: current_process_identity(),
        CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY: 120,
    }
    worker = HookWorker(store=store, workspace=workspace)
    try:
        first = worker.review_http_payload(
            payload={**payload, "guard_remaining_ms": 60_000},
            params={},
            default_harness="codex",
            home_dir=home,
            guard_home=store.guard_home,
            workspace=workspace,
        )
    finally:
        worker.close()
    assert first["policy_action"] == "review", first
    request_id = str(first["approval_request_id"])
    _allow_once(store, request_id, workspace)

    def admission_count() -> int:
        with sqlite3.connect(store.guard_home / "guard.db") as connection:
            (count,) = connection.execute(
                "select count(*) from guard_continuation_effects where event_name = 'native-review.call-admitted'"
            ).fetchone()
        return int(count)

    complete = GuardStore.complete_codex_live_decision
    python_settlements = 0

    def complete_after_review(*args, **kwargs):
        nonlocal python_settlements
        python_settlements += 1
        assert admission_count() == 0
        return complete(*args, **kwargs)

    monkeypatch.setattr(GuardStore, "complete_codex_live_decision", complete_after_review)

    posted = dict(payload)
    if hook_input == "changed-command":
        posted["tool_input"] = {"command": f"rm -rf {workspace / 'another-dir'}"}
    elif hook_input == "changed-session":
        posted["session_id"] = "another-session"
    request_payload = {"hook_input": json.dumps(posted)}
    if native_http:
        daemon = GuardDaemonServer(store, home_dir=home)
        daemon.start()
        try:
            # Exercise native settlement after the daemon has published the
            # workspace policy it needs to validate saved approval evidence.
            assert daemon.wait_for_hook_worker()
            publisher = daemon._server.hook_worker.policy_snapshot_publisher
            publisher.register_workspace(workspace)
            # Workspaces without overlays can stay deferred under an existing
            # ACK. Request a publication that explicitly covers this fixture.
            publisher.request_publish()
            assert publisher.wait_until_ready(time.monotonic() + 30, workspace=workspace), publisher.last_error
            request = urllib.request.Request(
                f"http://127.0.0.1:{daemon.port}/v1/requests/{request_id}/live-decision",
                data=json.dumps(request_payload).encode(),
                headers={"Content-Type": "application/json", "X-Guard-Token": daemon.auth_token},
                method="POST",
            )
            if hook_input == "witness-retry":
                with sqlite3.connect(store.guard_home / "guard.db") as connection:
                    connection.execute(
                        "CREATE TRIGGER reject_admission BEFORE INSERT ON guard_continuation_effects "
                        "WHEN NEW.event_name = 'native-review.call-admitted' "
                        "BEGIN SELECT RAISE(ABORT, 'fixture rejected admission'); END"
                    )
                with pytest.raises(http.client.RemoteDisconnected):
                    urllib.request.urlopen(request, timeout=15)
                resume = store.get_request_resume(request_id)
                assert resume is not None and resume["status"] == "pending"
                assert admission_count() == 0
                with sqlite3.connect(store.guard_home / "guard.db") as connection:
                    connection.execute("DROP TRIGGER reject_admission")
            try:
                with urllib.request.urlopen(request, timeout=15) as response:
                    reply = {"status": response.status, "body": json.load(response)}
            except urllib.error.HTTPError as refusal:
                with refusal:
                    if refusal.code != 409:
                        raise
                    reply = {"status": refusal.code, "body": json.load(refusal)}
            except http.client.RemoteDisconnected as error:
                log = store.guard_home / "logs" / "daemon.log"
                phases = []
                if log.is_file():
                    for line in log.read_text(encoding="utf-8").splitlines():
                        try:
                            entry = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(entry, dict) and entry.get("event") == "codex_live_decision_dropped":
                            phases.append(entry.get("detail"))
                if callable(add_note := getattr(error, "add_note", None)):
                    add_note(f"Rust live-decision failure phases: {phases}")
                raise
        finally:
            daemon.stop()
        assert python_settlements == 0, "The native route fell back to Python settlement"
    else:
        answer = _call(
            store.guard_home,
            {"request_id": request_id, "home_dir": str(home), "payload": request_payload},
        )
        reply = answer["ok"]
        assert isinstance(reply, dict), answer
        assert reply["no_store"] is False

    body = reply["body"]
    assert isinstance(body, dict)
    if hook_input in {"approved", "witness-retry"}:
        assert reply["status"] == 200, reply
        assert body["completed"] is True
        assert body["action"] == "allow"
        resume = store.get_request_resume(request_id)
        assert resume is not None
        assert resume["status"] == "sent"
        assert admission_count() == 1
    else:
        assert reply["status"] == 409, reply
        assert body["completed"] is False
        assert body.get("action") != "allow"
        assert admission_count() == 0
    # Admission only: the fixture removal is never executed.
    assert scratch.is_dir()
