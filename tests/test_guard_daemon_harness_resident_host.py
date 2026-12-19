"""The test daemon's server view reads the hook worker that reviewed the daemon's hooks.

The native daemon hands each hook review to the resident library, which the
harness runs in the test process. The Gauntlet taps that worker's reviews and
reads its route metrics to prove which route answered, so a view that built a
second worker would see no hook at all and every live case would end unproven.
"""

# pyright: reportPrivateUsage=false

from __future__ import annotations

import json
import os
import socket
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ci.guard_daemon_harness import GuardDaemonServer, _LibraryCallServer, _NativeServerView
from codex_plugin_scanner.guard.hook_review import hook_worker_readiness
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.routes import hook_calls
from codex_plugin_scanner.guard.store import GuardStore
from tests.test_guard_observe_mode_liveness import _review_request


@pytest.mark.parametrize(("event", "route"), [(None, None), ("copilotPermissionRequest", "permission_passthrough")])
def test_hook_review_passes_the_daemons_projected_event_and_route_to_the_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, event: str | None, route: str | None
) -> None:
    store = GuardStore(tmp_path / "guard-home")

    def review(**kwargs: object) -> dict[str, object]:
        return {"event": kwargs["event_name"], "route": kwargs["worker_route"]}

    worker = SimpleNamespace(review_http_payload=review)
    server = SimpleNamespace(hook_worker=worker, home_dir=tmp_path)
    monkeypatch.setattr(hook_calls, "_server", lambda _store, _args: server)
    args: dict[str, object] = {"harness": "copilot", "payload": {"event": "PreToolUse"}}
    if event is not None:
        args["event_name"] = event
        args["worker_route"] = route

    assert hook_calls.hook_review(store, args) == {"answer": {"event": event, "route": route}}


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.skipif(os.name not in {"posix", "nt"}, reason="publication liveness requires native file locks")
def test_workspace_readiness_uses_the_live_publication_then_falls_back_after_revocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard_home = tmp_path / "guard-home"
    workspace = tmp_path / "workspace"
    guard_home.mkdir(mode=0o700)
    workspace.mkdir()
    (workspace / ".hol-guard.toml").write_text('sandbox_analysis = "strict"\n', encoding="utf-8")
    prepared: list[tuple[HookWorker, dict[str, object] | None]] = []
    original = HookWorker.prepare_workspace_policy
    original_facts = HookWorker.workspace_readiness_facts
    original_step = hook_worker_readiness.workspace_readiness_step

    def tapped(
        worker: HookWorker,
        workspace: Path | None = None,
        *,
        deadline: float | None = None,
        for_readiness: bool = False,
    ) -> dict[str, object] | None:
        answer = original(worker, workspace, deadline=deadline, for_readiness=for_readiness)
        if for_readiness:
            prepared.append((worker, answer))
        return answer

    monkeypatch.setattr(HookWorker, "prepare_workspace_policy", tapped)

    def tapped_facts(worker: HookWorker, workspace: Path, *, deadline: float, include_proof: bool) -> dict[str, object]:
        answer = original_facts(worker, workspace, deadline=deadline, include_proof=include_proof)
        prepared.append((worker, answer))
        return answer

    monkeypatch.setattr(HookWorker, "workspace_readiness_facts", tapped_facts)

    def tapped_step(
        worker: HookWorker,
        workspace: Path,
        step: object,
        *,
        deadline: float,
        include_proof: bool,
        registration_probe: object = None,
        registration: object = None,
    ) -> dict[str, object]:
        answer = original_step(
            worker,
            workspace,
            step,
            deadline=deadline,
            include_proof=include_proof,
            registration_probe=registration_probe,
            registration=registration,
        )
        prepared.append((worker, answer))
        return answer

    monkeypatch.setattr(hook_worker_readiness, "workspace_readiness_step", tapped_step)
    daemon = GuardDaemonServer(GuardStore(guard_home), host="127.0.0.1", port=0)
    daemon.start()
    try:

        def request() -> dict[str, object]:
            query = urllib.parse.urlencode({"guard-home": guard_home, "workspace": workspace})
            incoming = urllib.request.Request(
                f"http://127.0.0.1:{daemon.port}/v1/hooks/omp/readiness?{query}",
                data=b"{}",
                headers={"Content-Type": "application/json", "X-Guard-Token": daemon.auth_token},
                method="POST",
            )
            with urllib.request.urlopen(incoming, timeout=30) as answer:
                assert answer.status == 200
                payload = json.load(answer)
            assert isinstance(payload, dict)
            return payload

        first = request()
        assert first["workspace_acknowledged"] is True
        assert prepared
        _, snapshot = prepared[-1]
        assert snapshot is not None and "direct_lane_proof" in snapshot
        # The debug resident may still be verifying its executable the
        # first time the daemon exercises the short native probe.
        for _ in range(10):
            prepare_count = len(prepared)
            assert request() == first
            if len(prepared) == prepare_count:
                break
        else:
            pytest.fail("warm readiness never skipped the workspace preparation call")

        worker, _ = prepared[-1]
        publisher = worker.policy_snapshot_publisher
        if os.name == "nt":
            # Withdrawing the ACK can fail after the publisher revokes its lease.
            # Even an unchanged private ACK and a live owner cannot replace that lock.
            acknowledgement = publisher._direct_lane_ack_path()
            original_ack = acknowledgement.read_bytes()
            publisher._release_workspace_readiness_lease()
            assert acknowledgement.read_bytes() == original_ack
        else:
            publisher._close_direct_lane_ack()
        assert request() == first
        assert len(prepared) > prepare_count
    finally:
        daemon.stop()


@pytest.mark.usefixtures("native_hook_force")
def test_the_view_reads_the_worker_that_reviewed_the_daemons_hooks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard_home = tmp_path / "guard-home"
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True)
    guard_home.mkdir(parents=True)
    daemon = GuardDaemonServer(GuardStore(guard_home), host="127.0.0.1", port=0)
    before_start = daemon._server.hook_worker
    seeded = daemon._server.request_capacity
    # Keep Oh My Pi hooks off the resident's direct lane so the daemon reviews them.
    monkeypatch.setenv("HOL_GUARD_PI_DIRECT_HOOK", "0")
    daemon.start()
    try:
        worker = daemon._server.hook_worker
        assert worker is not before_start
        # State a test seeds before the daemon runs stays the state it reads back.
        assert daemon._server.request_capacity is seeded
        reviewed: list[dict[str, Any]] = []
        original = worker.review_http_payload
        preparations: list[tuple[HookWorker, Path | None]] = []
        preparation_step = hook_worker_readiness.workspace_readiness_step

        def observe_preparation(
            owner: HookWorker,
            workspace: Path | None,
            step: object,
            *,
            deadline: float,
            include_proof: bool,
            allow_late_ready: bool = False,
            registration_probe: object = None,
            registration: object = None,
        ) -> dict[str, object]:
            # The daemon always supplies a registration envelope, even on its first call.
            if allow_late_ready and registration is not None and step == {"action": "begin"}:
                preparations.append((owner, workspace))
            return preparation_step(
                owner,
                workspace,
                step,
                deadline=deadline,
                include_proof=include_proof,
                allow_late_ready=allow_late_ready,
                registration_probe=registration_probe,
                registration=registration,
            )

        monkeypatch.setattr(hook_worker_readiness, "workspace_readiness_step", observe_preparation)

        def tapped(**kwargs: Any) -> Any:
            reviewed.append(kwargs)
            return original(**kwargs)

        monkeypatch.setattr(worker, "review_http_payload", tapped)

        def unexpected_query_projection(*_args: object, **_kwargs: object) -> Any:
            pytest.fail("the current daemon already resolved runtime-harness")

        monkeypatch.setattr(hook_calls, "native_runtime_harness_query", unexpected_query_projection)
        for query, runtime_harness in (
            ("", None),
            ("&runtime-harness=omp&runtime%2Dharness=+Oh-My-Pi%20&runtime-harness=", "Oh-My-Pi"),
            ("&runtime-harness=Oh-My-Pi&runtime-harness=+%09", None),
        ):
            payload = _review_request(
                daemon, endpoint="omp", guard_home=guard_home, workspace=workspace, extra_query=query
            )
            assert payload.get("decision") in {"allow", "deny"}
            assert reviewed[-1]["default_harness"] == "omp"
            assert reviewed[-1]["runtime_harness"] == runtime_harness
            assert reviewed[-1]["workspace_policy_observed"] is True
            assert "params" not in reviewed[-1]
        assert len(reviewed) == 3
        # The cold hook prepares the workspace. Later hooks can reuse its proof.
        assert 1 <= len(preparations) <= len(reviewed)
        assert all(owner is worker and prepared == workspace.resolve() for owner, prepared in preparations)
        assert worker.metrics.snapshot()["routes"].get("native_resident", 0) >= 3
        assert daemon._server.hook_worker is worker
    finally:
        daemon.stop()


class _Worker:
    def __init__(self, closes: bool) -> None:
        self.closes = closes
        self.deadline: float | None = None

    def close(self, *, deadline_monotonic: float | None = None) -> bool:
        self.deadline = deadline_monotonic
        return self.closes


class _Stoppable:
    def __init__(self) -> None:
        self.stopped = False

    def stop(self, timeout_seconds: float = 1.0) -> bool:
        self.stopped = True
        return True


class _Host:
    def __init__(self, worker: _Worker) -> None:
        self.hook_worker = worker
        self.runtime_resident_evidence_dispatch = _Stoppable()
        self.runtime_hook_evidence_writer = _Stoppable()
        self.closed = False

    def server_close(self, *, timeout_seconds: float = 0.5) -> bool:
        self.closed = True
        return True


def _daemon_with_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: _Host) -> GuardDaemonServer:
    guard_home = tmp_path / "guard-home"
    guard_home.mkdir()
    other = _Host(_Worker(closes=True))
    monkeypatch.setattr(hook_calls, "_SERVERS", {str(guard_home): host, str(tmp_path / "other-home"): other})
    daemon = GuardDaemonServer.__new__(GuardDaemonServer)
    daemon.store = GuardStore(guard_home)

    class _Native:
        _process = None

        def stop(self) -> None:
            pass

    class _Library:
        def close(self, *, deadline_monotonic: float) -> bool:
            return True

    daemon._daemon = _Native()
    daemon._library = _Library()
    return daemon


def test_stop_retires_the_in_process_hook_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The host's policy publisher kept calling the resident after the daemon
    # stopped, restarting it while cleanup tried to stop it.
    host = _Host(_Worker(closes=True))
    daemon = _daemon_with_host(tmp_path, monkeypatch, host)
    daemon.stop()
    assert host.hook_worker.deadline is not None
    assert host.runtime_resident_evidence_dispatch.stopped
    assert host.runtime_hook_evidence_writer.stopped
    assert host.closed
    assert list(hook_calls._SERVERS) == [str(tmp_path / "other-home")]
    assert daemon._finish_service() is True


def test_a_host_that_does_not_stop_fails_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    daemon = _daemon_with_host(tmp_path, monkeypatch, _Host(_Worker(closes=False)))
    daemon.stop()
    assert daemon._finish_service() is False



@pytest.mark.parametrize("closes", [False, True])
def test_stop_retires_unregistered_request_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, closes: bool) -> None:
    from codex_plugin_scanner.guard.routes import hook_calls

    host = _Host(_Worker(closes=closes))
    daemon = _daemon_with_host(tmp_path, monkeypatch, host)
    hook_calls._SERVERS.pop(str(daemon.store.guard_home))
    view = _NativeServerView(SimpleNamespace(store=daemon.store))
    object.__setattr__(view, "_host", host)
    daemon._server = view

    daemon.stop()

    assert host.hook_worker.deadline is not None
    assert host.runtime_resident_evidence_dispatch.stopped
    assert host.runtime_hook_evidence_writer.stopped
    assert host.closed
    assert daemon._finish_service() is closes
    assert daemon._pending_host_retirement == ([] if closes else [host])
    if not closes:
        daemon.stop()
        assert daemon._finish_service() is False


def test_stop_keeps_a_request_host_that_raises_until_cleanup_is_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_once(*, deadline_monotonic: float | None = None) -> bool:
        assert deadline_monotonic is not None
        raise RuntimeError("synthetic close failure")

    worker = _Worker(closes=True)
    host = _Host(worker)
    daemon = _daemon_with_host(tmp_path, monkeypatch, host)
    view = _NativeServerView(SimpleNamespace(store=daemon.store))
    object.__setattr__(view, "_host", host)
    daemon._server = view
    hook_calls._SERVERS.pop(str(daemon.store.guard_home))
    with monkeypatch.context() as temporary:
        temporary.setattr(worker, "close", fail_once)
        daemon.stop()
        assert daemon._finish_service() is False
        assert daemon._pending_host_retirement == [host]

    daemon.stop()

    assert daemon._finish_service() is True
    assert daemon._pending_host_retirement == []


def test_library_close_does_not_confirm_while_an_accepted_call_is_active(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contextlib import nullcontext

    listener_closed = threading.Event()
    call_started = threading.Event()
    release = threading.Event()
    calls = object.__new__(_LibraryCallServer)
    calls._listener = SimpleNamespace(close=listener_closed.set)
    calls._closed = threading.Event()
    calls._calls = threading.Condition()
    calls._active_calls = 1
    calls._connections = set()
    monkeypatch.setattr(calls, "_serve", lambda _connection: (call_started.set(), release.wait(2)))
    worker = threading.Thread(target=calls._serve_and_finish, args=(nullcontext(),), daemon=True)
    worker.start()
    try:
        assert call_started.wait(1)
        assert calls.close(deadline_monotonic=time.monotonic()) is False
        assert listener_closed.is_set()
    finally:
        release.set()
        worker.join(1)
    assert calls.close(deadline_monotonic=time.monotonic() + 1) is True


def test_daemon_retires_hosts_only_after_the_library_and_diagnostics_are_done(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = _Host(_Worker(closes=True))
    daemon = _daemon_with_host(tmp_path, monkeypatch, host)
    library_done = iter((False, True, True))
    drained = iter((False, True))

    def close_library(*, deadline_monotonic: float | None = None) -> bool:
        assert deadline_monotonic is None or deadline_monotonic > 0
        return next(library_done)

    def close_diagnostics(*, timeout_seconds: float = 0.5) -> bool:
        assert timeout_seconds >= 0
        return next(drained)

    monkeypatch.setattr(daemon._library, "close", close_library)
    monkeypatch.setattr(host, "server_close", close_diagnostics)
    daemon.stop()
    assert daemon._finish_service() is False
    assert host.hook_worker.deadline is None

    daemon.stop()
    assert daemon._finish_service() is False
    assert daemon._pending_host_retirement == [host]

    daemon.stop()
    assert daemon._finish_service() is True
    assert daemon._pending_host_retirement == []


def test_library_close_wakes_an_idle_reader_without_waiting_for_the_peer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    listening = threading.Event()
    call_started = threading.Event()
    received = []
    calls = object.__new__(_LibraryCallServer)
    calls._listener = SimpleNamespace(close=listening.set)
    calls._closed = threading.Event()
    calls._calls = threading.Condition()
    calls._active_calls = 1
    server, client = socket.socketpair()
    calls._connections = {server}

    def idle_read(connection: socket.socket) -> None:
        call_started.set()
        received.append(connection.recv(1))

    monkeypatch.setattr(calls, "_serve", idle_read)
    worker = threading.Thread(target=calls._serve_and_finish, args=(server,), daemon=True)
    worker.start()
    try:
        assert call_started.wait(1)
        assert calls.close(deadline_monotonic=time.monotonic() + 0.5) is True
        assert listening.is_set()
        assert received == [b""]
    finally:
        client.close()
        worker.join(1)
        server.close()


def test_library_call_drains_only_handler_work(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard import library_calls
    from codex_plugin_scanner.guard.routes import request_host

    joined: list[tuple[str, float]] = []

    def background_thread(name: str, *, daemon: bool) -> SimpleNamespace:
        return SimpleNamespace(
            name=name,
            daemon=daemon,
            is_alive=lambda: True,
            join=lambda timeout: joined.append((name, timeout)),
        )

    monkeypatch.setattr(library_calls, "run_library_call", lambda *_args: {"ok": True})
    monkeypatch.setattr(
        request_host.threading, "enumerate",
        lambda: [
            background_thread("MainThread", daemon=False),
            background_thread("other-test-work", daemon=False),
            background_thread("guard-cloud-connect", daemon=True),
            background_thread("hol-guard-mcp-discovery", daemon=False),
        ],
    )
    calls = object.__new__(_LibraryCallServer)
    calls._closed = threading.Event()
    calls.nonce = "synthetic-library-test"
    server, client = socket.socketpair()
    with server, client:
        client.settimeout(1)
        header = json.dumps({"nonce": calls.nonce, "guard_home": str(tmp_path)}).encode()
        client.sendall(header + b"\n{}")
        client.shutdown(socket.SHUT_WR)
        calls._serve(server)
        with client.makefile("rb") as result:
            assert json.loads(result.read()) == {"ok": True}

    assert [name for name, _timeout in joined] == ["guard-cloud-connect", "hol-guard-mcp-discovery"]
    assert all(0 < timeout <= request_host._BACKGROUND_LIMIT_SECONDS for _, timeout in joined)
