from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, TypedDict

import pytest
from typing_extensions import Unpack

from codex_plugin_scanner.guard import resident_evidence_drain
from codex_plugin_scanner.guard.resident_evidence_drain import ResidentEvidenceDrain
from tests.resident_evidence_drain_support import _batch, _host


def _publisher(executable: Path, *, native_consumer: bool) -> SimpleNamespace:
    features = [
        resident_evidence_drain.EVIDENCE_HEALTH_FEATURE,
        "hook-direct-evidence-observation-v1",
        "hook-direct-evidence-health-transition-v1",
    ]
    if native_consumer:
        features.extend(
            [resident_evidence_drain.EVIDENCE_CONSUMER_FEATURE, resident_evidence_drain.EVIDENCE_HEALTH_ACK_FEATURE]
        )
    publisher = SimpleNamespace(
        _last_runtime_status=SimpleNamespace(
            identity=SimpleNamespace(path=executable), capabilities=SimpleNamespace(features=features)
        )
    )
    if native_consumer:
        publisher.direct_evidence_consumer = lambda: (7, "fixture-publication")
    return publisher


class _Signals(TypedDict, total=False):
    epoch: str
    store_fatal: dict[str, str]
    store_fatal_ack: str
    store_fatal_repair: str


def _observed_batch(
    pending: dict[str, str] | None,
    *,
    clear_ack: bool = False,
    recover: bool = False,
    quiesced: bool | None = None,
    **signals: Unpack[_Signals],
) -> bytes:
    return _batch(
        record_count=0,
        observation={
            "delta": {"pages": 0, "records": 0, "failures": 0},
            "cursor": None,
            "quiesced": quiesced,
            "health": {"pending": pending, "clear_ack": clear_ack, "recover": recover},
        },
        **signals,
    )


def test_rotated_fatal_ack_keeps_the_replacement_repair(tmp_path: Path) -> None:
    executable = tmp_path / "runtime"
    host = _host(tmp_path)
    host.policy_snapshot_publisher = _publisher(executable, native_consumer=False)
    first = {"id": "first", "code": "native_guard_store_sqlite_corrupt"}
    second = {"id": "second", "code": "native_guard_store_sqlite_io"}
    first_ack = {"epoch": "e1", "id": "first"}
    second_ack = {"epoch": "e1", "id": "second"}
    new_epoch_ack = {"epoch": "e2", "id": "second"}
    replies = iter(
        [
            _observed_batch(first_ack, recover=True, store_fatal=first),
            None,
            _observed_batch(first_ack, store_fatal=first),
            _observed_batch(second_ack, clear_ack=True, recover=True, store_fatal=second, store_fatal_ack="first"),
            _observed_batch(new_epoch_ack, clear_ack=True, recover=True, store_fatal=second, epoch="e2"),
            _observed_batch(None, clear_ack=True, store_fatal_ack="second", epoch="e2"),
            _observed_batch(None, epoch="e2"),
        ]
    )
    requested_acks: list[dict[str, str] | None] = []
    recovered: list[dict[str, str]] = []

    def client(*, payload: bytes, **_kwargs: object) -> bytes | None:
        requested_acks.append(json.loads(payload)["request"]["batch"].get("store_fatal_ack"))
        return next(replies)

    def recover(fatal: dict[str, str]) -> str:
        recovered.append(fatal)
        return fatal["id"]

    host.activity_writer = SimpleNamespace(recover_drain_store_fatal=recover)
    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    for _ in range(7):
        assert drain.drain_once() is False
    assert recovered == [first, second, second]
    assert requested_acks == [None, first_ack, first_ack, first_ack, second_ack, new_epoch_ack, None]


def test_consumer_repair_requires_an_exact_native_check_and_ack(tmp_path: Path) -> None:
    executable = tmp_path / "runtime"
    host = _host(tmp_path)
    host.policy_snapshot_publisher = _publisher(executable, native_consumer=True)
    fatal = {"id": "fatal", "code": "native_guard_store_sqlite_corrupt"}
    pending = {"epoch": "e1", "id": "fatal"}
    replies = iter(
        [
            _observed_batch(pending, store_fatal=fatal),
            _observed_batch(pending, store_fatal=fatal, store_fatal_repair="old"),
            _observed_batch(pending, recover=True, store_fatal=fatal, store_fatal_repair="fatal"),
            _observed_batch(pending, store_fatal_ack="old"),
            _observed_batch(None, store_fatal_ack="fatal"),
            _observed_batch(None),
        ]
    )
    requests: list[dict[str, Any]] = []
    recovered: list[tuple[object, bool]] = []

    def client(*, payload: bytes, **_kwargs: object) -> bytes:
        requests.append(json.loads(payload)["request"]["batch"])
        return next(replies)

    def recover(failure: object, *, accept_healthy: bool) -> str:
        recovered.append((failure, accept_healthy))
        return "fatal"

    host.activity_writer = SimpleNamespace(recover_drain_store_fatal=recover)
    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    for _ in range(6):
        assert drain.drain_once() is False
    assert [request["observation"]["health"] for request in requests] == [
        {"pending": previous, "native_check": True} for previous in (None, pending, pending, pending, pending, None)
    ]
    assert [request.get("store_fatal_check") for request in requests] == [
        None,
        pending,
        pending,
        pending,
        pending,
        None,
    ]
    assert all("store_fatal_ack" not in request for request in requests)
    assert recovered == [(fatal, False)]
    assert drain._pending_store_fatal is None


@pytest.mark.parametrize("pending", [None, {"epoch": "e1", "id": "replacement"}])
def test_partial_repair_cannot_certify_shutdown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pending) -> None:
    executable = tmp_path / "runtime"
    host = _host(tmp_path)
    host.policy_snapshot_publisher = _publisher(executable, native_consumer=True)
    repairs = []
    host.activity_writer = SimpleNamespace(recover_drain_store_fatal=repairs.append)
    clock = [0.0]
    monkeypatch.setattr(resident_evidence_drain, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    def client(**_kwargs):
        clock[0] = 2.0
        return _observed_batch(pending, recover=True, quiesced=True, store_fatal={"id": "original"})

    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    assert not drain.stop(timeout_seconds=1.0)
    assert drain.failures == 1
    assert not repairs


def test_repair_requires_the_requested_epoch_and_repair_marker(tmp_path: Path) -> None:
    executable = tmp_path / "runtime"
    host = _host(tmp_path)
    host.policy_snapshot_publisher = _publisher(executable, native_consumer=True)
    calls: list[object] = []
    checks: list[object] = []
    host.activity_writer = SimpleNamespace(recover_drain_store_fatal=lambda fatal, **_kwargs: calls.append(fatal))
    pending = {"epoch": "e1", "id": "fatal"}
    fatal = {"id": "fatal"}
    replies = iter(
        [
            _observed_batch(pending, store_fatal=fatal),
            _observed_batch(pending, recover=True, store_fatal=fatal, store_fatal_repair="other"),
            _observed_batch(
                {**pending, "epoch": "e2"}, recover=True, epoch="e2", store_fatal=fatal, store_fatal_repair="fatal"
            ),
            _observed_batch(pending, recover=True, store_fatal=fatal, store_fatal_repair="fatal"),
        ]
    )

    def client(*, payload: bytes, **_kwargs: object) -> bytes:
        request = json.loads(payload)["request"]["batch"]
        checks.append(request.get("store_fatal_check"))
        return next(replies)

    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    for _ in range(3):
        assert not drain.drain_once()
        assert drain._pending_store_fatal == ("e1", "fatal")
        assert not calls
    assert drain.failures == 2
    assert not drain.drain_once()
    assert checks == [None, pending, pending, pending]
    assert calls == [fatal]
    assert drain._store_fatal_ack is None


def test_consumer_repair_does_not_start_after_shutdown_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executable = tmp_path / "runtime"
    host = _host(tmp_path)
    host.policy_snapshot_publisher = _publisher(executable, native_consumer=True)
    host.activity_writer = SimpleNamespace(
        recover_drain_store_fatal=lambda *_args, **_kwargs: pytest.fail("repair started after shutdown deadline")
    )
    clock = [0.0]
    monkeypatch.setattr(resident_evidence_drain, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    requests: list[dict[str, Any]] = []

    def client(*, payload: bytes, **_kwargs: object) -> bytes:
        requests.append(json.loads(payload)["request"]["batch"])
        clock[0] = 2.0
        return _observed_batch(
            {"epoch": "e1", "id": "fatal"},
            recover=True,
            quiesced=False,
            store_fatal={"id": "fatal", "code": "native_guard_store_sqlite_corrupt"},
        )

    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    assert not drain.stop(timeout_seconds=1.0)
    assert [request["observation"]["health"] for request in requests] == [{"pending": None, "native_check": False}]
    assert requests[0]["shutdown"] is True
    assert drain._pending_store_fatal == ("e1", "fatal")


@pytest.mark.parametrize("candidate", [False, True])
@pytest.mark.parametrize("native_failure_selection", [False, True])
def test_shutdown_recovery_waits_for_the_native_ack(
    tmp_path: Path, candidate: bool, native_failure_selection: bool
) -> None:
    executable = tmp_path / "runtime"
    host = _host(tmp_path)
    publisher = _publisher(executable, native_consumer=True)
    publisher._last_runtime_status.capabilities.features.append("hook-direct-evidence-shutdown-recovery-v1")
    if native_failure_selection:
        publisher._last_runtime_status.capabilities.features.append("hook-direct-evidence-shutdown-recovery-v2")
    if candidate:
        publisher.direct_evidence_consumer = lambda: None
        publisher.direct_evidence_consumer_attempt = lambda: ("fixture-attempt", 7)
    host.policy_snapshot_publisher = publisher
    host.activity_writer = None
    fatal = {"id": "fatal", "code": "native_guard_store_sqlite_corrupt"}
    pending = {"epoch": "e1", "id": "fatal"}
    replies = iter(
        [
            _observed_batch(pending, store_fatal=fatal, quiesced=False),
            _observed_batch(pending, store_fatal=fatal, quiesced=False),
            _observed_batch(None, store_fatal_ack="fatal", quiesced=True),
        ]
    )
    requests: list[dict[str, Any]] = []

    def client(*, payload: bytes, **_kwargs: object) -> bytes:
        requests.append(json.loads(payload)["request"]["batch"])
        return next(replies)

    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    assert drain.stop(timeout_seconds=1.0)
    assert all(request["shutdown"] for request in requests)
    assert all(("consumer_candidates" in request) == candidate for request in requests)
    if native_failure_selection:
        assert all("store_fatal_check" not in request and request["recover_store"] is True for request in requests)
        assert all("health" not in request["observation"] for request in requests)
    else:
        assert [request.get("store_fatal_check") for request in requests] == [None, pending, pending]
        assert [request.get("recover_store") for request in requests] == [None, True, True]
        assert all(request["observation"]["health"]["native_check"] for request in requests)
    assert drain._pending_store_fatal is None


def test_shutdown_cannot_combine_capabilities_across_an_upgrade(tmp_path: Path) -> None:
    executable = tmp_path / "runtime"
    host = _host(tmp_path)
    old = _publisher(executable, native_consumer=True)
    old._last_runtime_status.capabilities.features.append("hook-direct-evidence-shutdown-recovery-v1")
    replacement = _publisher(executable, native_consumer=True)
    replacement._last_runtime_status.capabilities.features.append("hook-direct-evidence-shutdown-recovery-v2")

    class Publisher:
        reads = 0

        def direct_evidence_consumer(self) -> tuple[int, str]:
            return 7, "fixture-publication"

        @property
        def _last_runtime_status(self) -> SimpleNamespace:
            self.reads += 1
            return (old if self.reads == 1 else replacement)._last_runtime_status

    host.policy_snapshot_publisher = Publisher()
    requests: list[dict[str, Any]] = []

    def client(*, payload: bytes, **_kwargs: object) -> bytes:
        requests.append(json.loads(payload)["request"]["batch"])
        return _observed_batch(None, quiesced=True)

    for _ in range(2):
        drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
        assert drain.stop(timeout_seconds=1.0)
    assert host.policy_snapshot_publisher.reads == 2
    assert all("recover_store" not in request for request in requests)
    assert "health" in requests[0]["observation"]
    assert "health" not in requests[1]["observation"]


def test_live_scheduler_does_not_dispatch_python_repair(tmp_path: Path) -> None:
    executable = tmp_path / "runtime"
    host = _host(tmp_path)
    publisher = _publisher(executable, native_consumer=True)
    publisher._last_runtime_status.capabilities.features.append("hook-direct-evidence-scheduled-recovery-v1")
    host.policy_snapshot_publisher = publisher
    host.activity_writer = SimpleNamespace(
        recover_drain_store_fatal=lambda *_args, **_kwargs: pytest.fail("live repair escaped the resident"),
        stats=lambda: pytest.fail("live repair fell back to the legacy writer"),
    )
    fatal = {"id": "fatal", "code": "native_guard_store_sqlite_corrupt"}
    requests: list[dict[str, Any]] = []

    def client(*, payload: bytes, **_kwargs: object) -> bytes:
        requests.append(json.loads(payload)["request"]["batch"])
        return _observed_batch({"epoch": "e1", "id": "fatal"}, recover=True, store_fatal=fatal)

    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    assert drain.drain_once() is False
    assert drain._pending_store_fatal is None
    assert "health" not in requests[0]["observation"]
    assert "store_fatal_check" not in requests[0]
