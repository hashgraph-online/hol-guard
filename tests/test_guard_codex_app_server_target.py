"""The Python side of the Codex app-server reachability proof.

Whether a target is safe and accepting connections is the native runtime's call,
tested in `rust/crates/guard-runtime/src/codex_app_server_target_op_tests.rs`.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.codex_app_server_target import codex_app_server_target_reachable, offer_session_json
from codex_plugin_scanner.guard.continuation_runtime import continuation_offer_facts
from codex_plugin_scanner.guard.store import GuardStore
from tests.codex_app_server_fake import codex_app_server


class NativeStub:
    def __init__(self, monkeypatch, answer):
        self.answer = answer
        self.calls: list[dict[str, object]] = []
        monkeypatch.setattr("codex_plugin_scanner.guard.mdm.runtime_request.runtime_answer", self)

    def __call__(self, feature, command, request, *, output_limit, timeout_seconds=None, **_):
        assert feature == "native-codex-app-server-target-v1" and command == "codex-app-server-target"
        assert output_limit > 0 and timeout_seconds and timeout_seconds > 0
        self.calls.append(json.loads(request))
        return self.answer


def test_the_recorded_target_and_this_process_roots_are_sent(monkeypatch):
    stub = NativeStub(monkeypatch, {"reachable": True})
    metadata = {"codex_thread_id": "thread-1", "codex_home": "/synthetic/home", "unrelated": "dropped"}

    assert codex_app_server_target_reachable(metadata) is True

    [request] = stub.calls
    assert request["metadata"] == {"codex_thread_id": "thread-1", "codex_home": "/synthetic/home"}
    assert request["home_dir"] == str(Path.home())
    assert request["temp_dir"] == tempfile.gettempdir()
    assert request["cwd"] == os.getcwd()


@pytest.mark.parametrize("answer", [{"reachable": False}, {"reachable": "yes"}, {}, None])
def test_only_a_native_true_proves_the_target(monkeypatch, answer):
    NativeStub(monkeypatch, answer)

    assert codex_app_server_target_reachable({"codex_thread_id": "thread-1"}) is False


def test_metadata_that_cannot_be_encoded_proves_nothing(monkeypatch):
    stub = NativeStub(monkeypatch, {"reachable": True})

    assert codex_app_server_target_reachable({"codex_thread_id": float("nan"), "thread_id": object()}) is False
    assert stub.calls == []


def test_offer_only_carries_target_fields_and_rejects_bad_locations():
    metadata = {"conversationId": "thread-one", "codexHome": "local", "unrelated": "omit"}
    session = json.loads(offer_session_json(metadata))
    probe = session.pop("probe")
    assert session == {"conversationId": "thread-one"}
    assert probe == {
        "metadata": {"codexHome": "local"},
        "cwd": os.getcwd(),
        "home_dir": str(Path.home()),
        "temp_dir": tempfile.gettempdir(),
    }
    mixed = {**metadata, "threadId": 42, "app_server_socket": 7, "appServerSocket": {"nested": "omit"}}
    assert json.loads(offer_session_json(mixed)) == {**session, "probe": probe}
    for invalid in (object(), float("nan"), "x" * (1024 * 1024)):
        assert json.loads(offer_session_json({**metadata, "app_server_socket": invalid})) == {**session, "probe": None}


@pytest.mark.skipif(os.name != "posix", reason="requires a Unix control socket")
def test_offer_checks_the_recorded_socket_without_another_process(tmp_path, monkeypatch, native_hook_force):
    def unexpected_probe(*_args, **_kwargs):
        pytest.fail("the resident has already checked this target")

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.continuation_runtime.codex_app_server_target_reachable", unexpected_probe
    )
    store = GuardStore(tmp_path / "home")
    with codex_app_server() as server:
        metadata = {
            "threadId": "thread-one",
            "session_id": 42,
            "app_server_socket": 7,
            "appServerSocket": str(server.socket_path),
        }

        def facts():
            return continuation_offer_facts(
                store, harness="codex", operation={"metadata": metadata}, observed_at=datetime.now(timezone.utc)
            )

        live = facts()
        assert live.session_target_verified is True
        assert server.continuations() == []
    closed = facts()
    assert closed.opaque_target_id == live.opaque_target_id
    assert closed.session_target_verified is False
