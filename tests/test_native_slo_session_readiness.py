from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from scripts import native_slo_session as session_module
from scripts.native_slo_session import AdapterSession


@pytest.mark.parametrize("preparation_seconds", [0.05, 0.401])
def test_session_readiness_uses_registered_workspace_and_preserves_budget(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, preparation_seconds: float
) -> None:
    workspace = tmp_path / "workspace"
    registered: set[Path] = set()
    publications: list[Path] = []
    clock = [10.0]

    def register_workspace(path: Path) -> bool:
        if path in registered:
            return False
        registered.add(path)
        return True

    def start_daemon() -> None:
        publications.extend(registered)

    def prepare_workspace_policy(path: Path, *, deadline: float) -> object:
        assert deadline == pytest.approx(10.4)
        if register_workspace(path):
            publications.append(path)
            clock[0] += 0.4
        clock[0] += preparation_seconds
        return object()

    publisher = SimpleNamespace(register_workspace=register_workspace)
    worker = SimpleNamespace(
        policy_snapshot_publisher=publisher,
        prepare_workspace_policy=prepare_workspace_policy,
        review_http_payload=lambda **_kwargs: {},
        metrics=SimpleNamespace(record_route=lambda _route: None),
    )
    daemon = SimpleNamespace(_server=SimpleNamespace(hook_worker=worker), start=start_daemon, port=12345)
    session = cast(AdapterSession, SimpleNamespace(daemon=daemon, workspace=workspace))
    monkeypatch.setattr(session_module.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(session_module.time, "perf_counter", lambda: clock[0])

    if preparation_seconds > 0.4:
        with pytest.raises(RuntimeError, match=r"native readiness exceeded budget \(401\.000 ms\)"):
            AdapterSession.start(session)
    else:
        AdapterSession.start(session)
        assert session.readiness_ms == pytest.approx(50.0)

    assert publications == [workspace]
    assert registered == {workspace}
    assert session._connection is not None
    session._connection.close()


def test_session_reads_routes_from_the_worker_the_running_daemon_uses(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def make_worker() -> SimpleNamespace:
        worker = SimpleNamespace(
            policy_snapshot_publisher=SimpleNamespace(register_workspace=lambda _path: True),
            prepare_workspace_policy=lambda _path, *, deadline: object(),
            metrics=SimpleNamespace(record_route=lambda _route: None),
        )

        def review_http_payload(*, payload: dict[str, object]) -> dict[str, object]:
            del payload
            worker.metrics.record_route("native_resident")
            return {"decision": "allow"}

        worker.review_http_payload = review_http_payload
        return worker

    before_start = make_worker()
    running = make_worker()
    server = SimpleNamespace(hook_worker=before_start)
    daemon = SimpleNamespace(_server=server, start=lambda: setattr(server, "hook_worker", running), port=12345)
    session = object.__new__(AdapterSession)
    session.daemon = cast(session_module.GuardDaemonServer, daemon)
    session.workspace = tmp_path / "workspace"
    session.guard_home = tmp_path / "guard-home"
    session._route_tracker = None

    def answer(_daemon: object, *, request_payload: dict[str, object], **_kwargs: object) -> dict[str, object]:
        return running.review_http_payload(payload=request_payload)

    monkeypatch.setattr(session_module, "_request", answer)
    with pytest.raises(RuntimeError, match="adapter session is not started"):
        session.observe("claude-code", "PostToolUse", "1k")

    session.start()
    try:
        observation = session.observe("claude-code", "PostToolUse", "1k")
    finally:
        assert session._connection is not None
        session._connection.close()

    assert observation.route == "native_resident"
    assert observation.allowed


def test_readiness_counts_a_slow_lookup_of_the_running_worker(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    clock = [100.0]
    worker = SimpleNamespace(
        policy_snapshot_publisher=SimpleNamespace(register_workspace=lambda _path: True),
        prepare_workspace_policy=lambda _path, *, deadline: object(),
        review_http_payload=lambda *, payload: payload,
        metrics=SimpleNamespace(record_route=lambda _route: None),
    )

    class Server:
        running = False

        @property
        def hook_worker(self) -> SimpleNamespace:
            if self.running:
                clock[0] += 2.0
            return worker

    server = Server()
    daemon = SimpleNamespace(_server=server, start=lambda: setattr(server, "running", True), port=12345)
    session = object.__new__(AdapterSession)
    session.daemon = cast(session_module.GuardDaemonServer, daemon)
    session.workspace = tmp_path / "workspace"
    session._route_tracker = None
    monkeypatch.setattr(session_module.time, "perf_counter", lambda: clock[0])
    monkeypatch.setattr(session_module.time, "monotonic", lambda: clock[0])

    with pytest.raises(RuntimeError, match="native readiness exceeded budget"):
        session.start()


def test_startup_failure_records_bounded_capacity_before_cleanup(monkeypatch, capsys) -> None:
    session = object.__new__(AdapterSession)
    events: list[str] = []
    failure = RuntimeError("private startup detail")

    def fail_start() -> None:
        raise failure

    def stats() -> dict[str, object]:
        events.append("stats")
        return {
            "active": 1,
            "limit": 2,
            "queued": 0,
            "queued_limit": 4,
            "expired": True,
            "cancelled": -1,
            "retained_bytes": 2**32,
            "rejected": {"private detail": 1},
            "unexpected": "private value",
        }

    session.daemon = cast(
        session_module.GuardDaemonServer,
        SimpleNamespace(
            hook_capacity=stats,
        ),
    )
    monkeypatch.setattr(session, "start", fail_start)
    monkeypatch.setattr(session, "close", lambda: events.append("close"))

    with pytest.raises(RuntimeError) as raised:
        session.__enter__()

    assert raised.value is failure
    assert events == ["stats", "close"]
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(captured.err) == {
        "schema": "hol-guard.native-startup-failure.v1",
        "workers": {"active": 1, "limit": 2, "queued": 0, "queued_limit": 4},
    }


def test_startup_diagnostic_failure_preserves_original_failure_and_cleanup(monkeypatch, capsys) -> None:
    session = object.__new__(AdapterSession)
    failure = RuntimeError("startup failed")
    closed: list[bool] = []

    def fail_start() -> None:
        raise failure

    def fail_stats() -> None:
        raise ValueError("diagnostic unavailable")

    session.daemon = cast(
        session_module.GuardDaemonServer,
        SimpleNamespace(
            hook_capacity=fail_stats,
        ),
    )
    monkeypatch.setattr(session, "start", fail_start)
    monkeypatch.setattr(session, "close", lambda: closed.append(True))

    with pytest.raises(RuntimeError) as raised:
        session.__enter__()

    assert raised.value is failure
    assert closed == [True]
    assert capsys.readouterr().err == ""
