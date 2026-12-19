from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import resident_evidence_drain
from codex_plugin_scanner.guard.resident_evidence_drain import ResidentEvidenceDrain, _decode_batch


def _batch(*, record_count: int, pages: int = 1, more: bool = False, failed: bool = False, **signals: object) -> bytes:
    value: dict[str, object] = {
        "schema": "guard-hook-direct-evidence-batch.v1",
        "record_count": record_count,
        "pages": pages,
        "more": more,
        "failed": failed,
        "epoch": "e1",
        **signals,
    }
    return json.dumps(value).encode()


def _host(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        guard_home=tmp_path,
        policy_snapshot_publisher=object(),
        activity_writer=None,
    )


def test_resident_drain_uses_one_request_for_all_pages_from_the_resident(tmp_path: Path) -> None:
    requests: list[dict[str, object]] = []

    def client(**values: object) -> bytes:
        requests.append(values)
        return _batch(record_count=3, pages=2)

    drain = ResidentEvidenceDrain(
        _host(tmp_path),
        transport=lambda: (tmp_path / "runtime", client),
    )

    assert drain.drain_once() is False
    assert drain.pages == 2
    assert drain.records == 3
    assert drain.failures == 0
    assert len(requests) == 1
    request = json.loads(requests[0]["payload"])
    assert request["request"]["guard_home"] == str(tmp_path)
    batch = request["request"]["batch"]
    assert batch["shutdown"] is False
    assert 0 < batch["budget_ms"] < request["deadline_budget_ms"]


def test_resident_drain_waits_to_retry_after_a_partial_failure(tmp_path: Path) -> None:
    batches = [
        _batch(record_count=4, pages=2, failed=True),
        _batch(record_count=1, more=True),
    ]
    requests: list[dict[str, object]] = []

    def client(**values: object) -> bytes:
        requests.append(values)
        return batches.pop(0)

    drain = ResidentEvidenceDrain(_host(tmp_path), transport=lambda: (tmp_path / "runtime", client))

    assert drain.drain_once() is False
    assert drain.failures == 1
    assert drain.records == 4
    assert len(requests) == 1
    assert drain.drain_once() is True
    assert json.loads(requests[1]["payload"])["operation"] == "hook_direct_evidence_commit"


def test_resident_drain_shutdown_budget_skips_expired_final_poll(tmp_path: Path) -> None:
    requests: list[dict[str, object]] = []

    def client(**values: object) -> bytes:
        requests.append(values)
        return _batch(record_count=0)

    drain = ResidentEvidenceDrain(_host(tmp_path), transport=lambda: (tmp_path / "runtime", client))

    assert drain.stop(timeout_seconds=0) is True
    assert requests == []


def test_resident_drain_shutdown_commits_the_final_page_in_one_request(tmp_path: Path) -> None:
    batches = [_batch(record_count=1)]
    requests: list[dict[str, object]] = []

    def client(**values: object) -> bytes:
        requests.append(values)
        return batches.pop(0)

    drain = ResidentEvidenceDrain(_host(tmp_path), transport=lambda: (tmp_path / "runtime", client))

    assert drain.stop(timeout_seconds=1) is True
    assert len(requests) == 1
    assert drain.records == 1
    assert json.loads(requests[0]["payload"])["request"]["batch"]["shutdown"] is True


@pytest.mark.parametrize("projected", [False, True])
def test_native_observer_counts_without_replaying_a_lost_reply_and_requires_shutdown_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, projected: bool
) -> None:
    host = _host(tmp_path)
    executable = tmp_path / "runtime"
    publication = "a" * 32
    features = [resident_evidence_drain.EVIDENCE_CONSUMER_FEATURE]
    if projected:
        features.append("hook-direct-evidence-observation-v1")
    host.policy_snapshot_publisher = SimpleNamespace(
        _last_runtime_status=SimpleNamespace(
            identity=SimpleNamespace(path=executable),
            capabilities=SimpleNamespace(features=features),
        ),
        direct_evidence_consumer=lambda: (17, publication),
    )
    totals = {"pages": 2, "records": 5, "failures": 1}
    observed = _batch(record_count=0, pages=0, consumer={"quiesced": False, "totals": totals})
    complete = _batch(record_count=0, pages=0, consumer={"quiesced": True, "totals": totals})
    if projected:
        cursor = {"epoch": "e1", "totals": totals}
        zero = {"pages": 0, "records": 0, "failures": 0}
        first = _batch(record_count=0, pages=0, observation={"delta": totals, "cursor": cursor, "quiesced": None})
        idle = _batch(record_count=0, pages=0, observation={"delta": zero, "cursor": cursor, "quiesced": None})
        complete = _batch(record_count=0, pages=0, observation={"delta": zero, "cursor": cursor, "quiesced": True})
        replies = iter([first, None, idle, None, observed, complete])
    else:
        replies = iter([observed, None, observed, None, observed, complete])
    batches: list[dict[str, object]] = []
    slept: list[float] = []
    monkeypatch.setattr(resident_evidence_drain.time, "sleep", slept.append)

    def client(*, payload: bytes, **_values: object) -> bytes | None:
        batches.append(json.loads(payload)["request"]["batch"])
        return next(replies)

    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    for _ in range(3):
        assert drain.drain_once() is False
    assert (drain.pages, drain.records) == (2, 5)
    assert drain.stop()
    assert (drain.pages, drain.records) == (2, 5)
    assert [batch["shutdown"] for batch in batches] == [False, False, False, True, True, True]
    assert all(batch["consumer"] == {"resident_generation": 17, "publication": publication} for batch in batches)
    if projected:
        assert batches[0]["observation"] == {"cursor": None}
        assert all(batch["observation"] == {"cursor": cursor} for batch in batches[1:])
        assert drain.failures == 4
    assert len(slept) == 2


def test_native_shutdown_cannot_claim_quiescence_without_a_transport(tmp_path: Path) -> None:
    host = _host(tmp_path)
    host.policy_snapshot_publisher = SimpleNamespace(direct_evidence_consumer=lambda: (17, "b" * 32))
    drain = ResidentEvidenceDrain(host, transport=lambda: None)
    assert drain.stop(timeout_seconds=0) is False


def test_legacy_batch_reconciles_unobserved_native_totals(tmp_path: Path) -> None:
    host = _host(tmp_path)
    executable = tmp_path / "runtime"
    publications: list[tuple[int, str] | None] = [(17, "a" * 32)]
    host.policy_snapshot_publisher = SimpleNamespace(
        _last_runtime_status=SimpleNamespace(
            identity=SimpleNamespace(path=executable),
            capabilities=SimpleNamespace(features=[resident_evidence_drain.EVIDENCE_CONSUMER_FEATURE]),
        ),
        direct_evidence_consumer=lambda: publications[0],
    )
    before = {"pages": 1, "records": 2, "failures": 0}
    later = {"pages": 2, "records": 5, "failures": 0}
    replies = iter(
        [
            _batch(record_count=0, pages=0, consumer={"quiesced": False, "totals": before}),
            _batch(record_count=2, native_totals=later),
            _batch(record_count=0, pages=0, native_totals=later),
        ]
    )
    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, lambda **_: next(replies)))

    assert drain.drain_once() is False
    assert (drain.pages, drain.records) == (1, 2)
    publications[0] = None
    assert drain.drain_once() is False
    assert drain.drain_once() is False
    assert (drain.pages, drain.records) == (3, 7)


@pytest.mark.parametrize(
    ("reply", "quiet"),
    [
        (None, False),
        (_batch(record_count=0, pages=0), False),
        (_batch(record_count=0, pages=0, legacy_quiesced=True), True),
        (
            _batch(
                record_count=0,
                pages=0,
                consumer={"quiesced": True, "totals": {"pages": 0, "records": 0, "failures": 0}},
            ),
            True,
        ),
    ],
)
def test_uncertain_consumer_shutdown_requires_reconciliation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reply: bytes | None, quiet: bool
) -> None:
    host = _host(tmp_path)
    executable = tmp_path / "runtime"
    publication = "a" * 32
    host.policy_snapshot_publisher = SimpleNamespace(
        _last_runtime_status=SimpleNamespace(
            identity=SimpleNamespace(path=executable),
            capabilities=SimpleNamespace(features=[resident_evidence_drain.EVIDENCE_CONSUMER_FEATURE]),
        ),
        direct_evidence_consumer_attempt=lambda: (publication, 17),
    )
    clock = [0.0]

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    monkeypatch.setattr(resident_evidence_drain, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep))

    def client(*, payload: bytes, **_values: object) -> bytes | None:
        batch = json.loads(payload)["request"]["batch"]
        assert batch["consumer_candidates"] == {"attempted": publication, "previous": None, "resident_generation": 17}
        assert batch["shutdown"] is True
        assert "consumer" not in batch
        return reply

    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    assert drain.stop(timeout_seconds=0.025) is quiet


@pytest.mark.parametrize(("candidate_wait", "generation"), [(False, 17), (True, None), (True, 17)])
def test_uncertain_shutdown_waits_natively_with_candidate_proof(
    tmp_path: Path, candidate_wait: bool, generation: int | None
) -> None:
    host = _host(tmp_path)
    executable = tmp_path / "runtime"
    features = {
        resident_evidence_drain.EVIDENCE_CONSUMER_FEATURE,
        resident_evidence_drain.EVIDENCE_SHUTDOWN_RECOVERY_FEATURE,
        resident_evidence_drain._EVIDENCE_SHUTDOWN_RECOVERY_V2_FEATURE,
        resident_evidence_drain._EVIDENCE_SHUTDOWN_WAIT_FEATURE,
    }
    if candidate_wait:
        features.add(resident_evidence_drain._EVIDENCE_CANDIDATE_SHUTDOWN_WAIT_FEATURE)
    host.policy_snapshot_publisher = SimpleNamespace(
        _last_runtime_status=SimpleNamespace(
            identity=SimpleNamespace(path=executable), capabilities=SimpleNamespace(features=features)
        ),
        direct_evidence_consumer=lambda: (17, "previous"),
        direct_evidence_consumer_attempt=lambda: ("attempted", generation),
    )
    requests: list[dict[str, object]] = []

    def client(*, payload: bytes, **_values: object) -> bytes:
        requests.append(json.loads(payload)["request"]["batch"])
        return _batch(
            record_count=0, pages=0, consumer={"totals": {"pages": 0, "records": 0, "failures": 0}, "quiesced": True}
        )

    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    assert drain.stop(timeout_seconds=0.5)
    (batch,) = requests
    assert batch["consumer_candidates"] == {
        "attempted": "attempted",
        "previous": "previous",
        "resident_generation": generation,
    }
    assert batch["recover_store"] is True
    if candidate_wait and generation is not None:
        assert batch["wait_for_quiescence"] is True
    else:
        assert "wait_for_quiescence" not in batch


def test_resident_drain_shutdown_uses_the_remaining_budget_for_another_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [0.0]
    monkeypatch.setattr(resident_evidence_drain, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    deadlines: list[object] = []

    def client(**values: object) -> bytes:
        deadlines.append(values["deadline_monotonic"])
        clock[0] += 1.8
        return _batch(record_count=1, more=len(deadlines) == 1)

    drain = ResidentEvidenceDrain(_host(tmp_path), transport=lambda: (tmp_path / "runtime", client))
    assert drain.stop(timeout_seconds=3.5)
    assert deadlines == [2.0, 3.5]
    assert drain.records == 2


def test_resident_drain_does_not_record_page_contents_in_python(tmp_path: Path) -> None:
    received: list[object] = []

    def client(**_values: object) -> bytes:
        received.append("called")
        return _batch(record_count=1)

    host = _host(tmp_path)
    host.activity_writer = SimpleNamespace(submit_native_decision_receipt=lambda **_: received.append("written"))
    drain = ResidentEvidenceDrain(host, transport=lambda: (tmp_path / "runtime", client))

    assert drain.drain_once() is False
    assert received == ["called"]


def test_resident_drain_rejects_invalid_pages(tmp_path: Path) -> None:
    drain = ResidentEvidenceDrain(_host(tmp_path), transport=lambda: (tmp_path, lambda **_: b"not-json"))

    assert drain.drain_once() is False
    assert drain.failures == 1


def test_drain_reuses_the_live_transport_for_fatal_acknowledgements(tmp_path: Path) -> None:
    executable = tmp_path / "runtime"
    host = _host(tmp_path)
    host.policy_snapshot_publisher = SimpleNamespace(
        _last_runtime_status=SimpleNamespace(
            identity=SimpleNamespace(path=executable),
            capabilities=SimpleNamespace(features=["hook-direct-evidence-health-v1"]),
        )
    )
    first = {"id": "first", "code": "native_guard_store_sqlite_corrupt"}
    second = {"id": "second", "code": "native_guard_store_sqlite_io"}
    replies = iter(
        [
            _batch(record_count=0, store_fatal=first),
            None,
            _batch(record_count=0, store_fatal=first),
            _batch(record_count=0, store_fatal=second, store_fatal_ack="first"),
            _batch(record_count=0, store_fatal=second, epoch="e2"),
            _batch(record_count=0, store_fatal_ack="second", epoch="e2"),
            _batch(record_count=0, epoch="e2"),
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

    def unexpected_stats() -> None:
        pytest.fail("the drain must not open a writer stats transport")

    host.activity_writer = SimpleNamespace(recover_drain_store_fatal=recover, stats=unexpected_stats)
    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    for _ in range(7):
        assert drain.drain_once() is False
    assert recovered == [first, second, second]
    first_ack = {"epoch": "e1", "id": "first"}
    assert requested_acks == [
        None,
        first_ack,
        first_ack,
        first_ack,
        {"epoch": "e1", "id": "second"},
        {"epoch": "e2", "id": "second"},
        None,
    ]


@pytest.mark.parametrize(
    "corrupt,shutdown,native_recovery",
    [(False, False, False), (True, False, False), (False, True, False), (True, False, True), (False, True, True)],
)
def test_native_health_check_only_delegates_an_exact_corrupt_failure(
    tmp_path: Path, corrupt: bool, shutdown: bool, native_recovery: bool
) -> None:
    executable = tmp_path / "runtime"
    host = _host(tmp_path)
    host.policy_snapshot_publisher = SimpleNamespace(
        direct_evidence_consumer=lambda: (7, "fixture-publication"),
        _last_runtime_status=SimpleNamespace(
            identity=SimpleNamespace(path=executable),
            capabilities=SimpleNamespace(
                features=[
                    resident_evidence_drain.EVIDENCE_CONSUMER_FEATURE,
                    resident_evidence_drain.EVIDENCE_HEALTH_FEATURE,
                    resident_evidence_drain.EVIDENCE_HEALTH_ACK_FEATURE,
                    *(["hook-direct-evidence-recovery-v1"] if native_recovery else []),
                ]
            ),
        ),
    )
    fatal = {"id": "fatal", "code": "native_guard_store_sqlite_corrupt"}
    first = _batch(record_count=0, store_fatal=fatal)
    confirmed = _batch(
        record_count=0,
        store_fatal_ack="fatal",
        consumer={"quiesced": True, "totals": {"pages": 0, "records": 0, "failures": 0}},
    )
    repair = _batch(record_count=0, store_fatal=fatal, store_fatal_repair=None if native_recovery else "fatal")
    replies = [first, None, _batch(record_count=0, store_fatal=fatal, store_fatal_repair="old")]
    replies.extend([repair, confirmed] if corrupt else [confirmed, _batch(record_count=0)])
    requests: list[dict[str, object]] = []
    recoveries: list[tuple[object, bool]] = []

    def client(*, payload: bytes, **_kwargs: object) -> bytes | None:
        requests.append(json.loads(payload)["request"]["batch"])
        return replies.pop(0)

    def recover(failure: object, *, accept_healthy: bool) -> str:
        recoveries.append((failure, accept_healthy))
        return "fatal"

    host.activity_writer = SimpleNamespace(recover_drain_store_fatal=recover)
    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    for _ in range(3 if shutdown else 5):
        assert drain.drain_once() is False
    if shutdown:
        assert drain.stop(timeout_seconds=0.1)
        assert requests[-1]["shutdown"] is True
    expected = {"epoch": "e1", "id": "fatal"}
    checks = [None, expected, expected, expected]
    if not shutdown:
        checks.append(expected if corrupt else None)
    assert [request.get("store_fatal_check") for request in requests] == checks
    assert [bool(request.get("recover_store")) for request in requests] == [
        native_recovery and check is not None and not request["shutdown"]
        for check, request in zip(checks, requests, strict=True)
    ]
    assert all("store_fatal_ack" not in request for request in requests)
    assert recoveries == ([(fatal, False)] if corrupt and not native_recovery else [])
    assert drain._pending_store_fatal is None


@pytest.mark.parametrize("recovered,acknowledged", [(False, False), (True, False), (True, True)])
def test_legacy_shutdown_waits_for_the_recovered_fatal_acknowledgement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recovered: bool, acknowledged: bool
) -> None:
    executable = tmp_path / "runtime"
    host = _host(tmp_path)
    host.policy_snapshot_publisher = SimpleNamespace(
        _last_runtime_status=SimpleNamespace(
            identity=SimpleNamespace(path=executable),
            capabilities=SimpleNamespace(features=[resident_evidence_drain.EVIDENCE_HEALTH_FEATURE]),
        )
    )
    host.activity_writer = SimpleNamespace(recover_drain_store_fatal=lambda fatal: fatal["id"] if recovered else None)
    clock = [0.0]

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    monkeypatch.setattr(resident_evidence_drain, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep))
    requests: list[dict[str, str] | None] = []

    def client(*, payload: bytes, **_kwargs: object) -> bytes | None:
        requests.append(json.loads(payload)["request"]["batch"].get("store_fatal_ack"))
        if len(requests) == 1 or not recovered:
            return _batch(record_count=0, pages=0, store_fatal={"id": "fatal"})
        if acknowledged and len(requests) == 3:
            return _batch(record_count=0, pages=0, store_fatal_ack="fatal")
        return None

    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))

    assert drain.stop(timeout_seconds=0.025) is acknowledged
    ack = {"epoch": "e1", "id": "fatal"}
    assert requests == ([None, ack, ack] if recovered else [None, None, None])


@pytest.mark.parametrize("advertised", [False, True])
def test_older_drain_peer_still_uses_the_existing_writer_recovery(tmp_path: Path, advertised: bool) -> None:
    host = _host(tmp_path)
    executable = tmp_path / "runtime"
    host.policy_snapshot_publisher = SimpleNamespace(
        _last_runtime_status=SimpleNamespace(
            identity=SimpleNamespace(path=executable),
            capabilities=SimpleNamespace(features=["hook-direct-evidence-health-v1"] if advertised else []),
        )
    )
    recovered = []
    host.activity_writer = SimpleNamespace(stats=lambda: recovered.append("stats"))

    def client(*, payload: bytes, **_kwargs: object) -> bytes:
        assert "store_fatal_ack" not in json.loads(payload)["request"]["batch"]
        return _batch(record_count=0, store_fatal={"id": "fatal", "code": "native_guard_store_sqlite_corrupt"})

    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    assert drain.drain_once() is False
    assert recovered == ["stats"]


def test_page_decoder_is_independent_of_route_counters() -> None:
    assert _decode_batch(_batch(record_count=0)) == (1, 0, False, False)
    assert _decode_batch(_batch(record_count=0, counters={"by_harness": "bad"})) == (1, 0, False, False)


def test_resident_drain_backs_off_while_idle_and_returns_to_base_after_records(tmp_path: Path) -> None:
    drain = ResidentEvidenceDrain(_host(tmp_path), transport=lambda: None)
    base = resident_evidence_drain._DRAIN_INTERVAL_SECONDS
    ceiling = resident_evidence_drain._IDLE_INTERVAL_MAX_SECONDS

    waits = [base]
    for _ in range(8):
        waits.append(drain._next_wait_seconds(waits[-1], drained=False))
    assert waits[1] == base * 2
    assert waits == sorted(waits)
    assert waits[-1] == ceiling
    assert drain._next_wait_seconds(ceiling, drained=True) == base


def test_resident_drain_loop_polls_less_while_the_queue_is_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[float] = []
    waits: list[float] = []

    def client(**_values: object) -> bytes:
        requests.append(0.0)
        return _batch(record_count=0, pages=0)

    drain = ResidentEvidenceDrain(_host(tmp_path), transport=lambda: (tmp_path / "runtime", client))

    def wait(seconds: float) -> bool:
        waits.append(seconds)
        if len(waits) >= 5:
            drain._stop.set()
        return drain._stop.is_set()

    monkeypatch.setattr(drain._stop, "wait", wait)
    drain._run()

    assert len(requests) == 5
    assert waits == sorted(waits)
    assert waits[0] > resident_evidence_drain._DRAIN_INTERVAL_SECONDS


@pytest.mark.parametrize("native_shutdown_wait", [False, True])
def test_resident_scheduled_observation_skips_background_rpc_only_while_confirmed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_shutdown_wait: bool
) -> None:
    executable = tmp_path / "runtime"
    requests: list[dict[str, object]] = []
    status = SimpleNamespace(
        identity=SimpleNamespace(path=executable),
        capabilities=SimpleNamespace(
            features={
                resident_evidence_drain.EVIDENCE_CONSUMER_FEATURE,
                resident_evidence_drain.EVIDENCE_SCHEDULED_RECOVERY_FEATURE,
                resident_evidence_drain.EVIDENCE_SHUTDOWN_RECOVERY_FEATURE,
                resident_evidence_drain._EVIDENCE_SHUTDOWN_RECOVERY_V2_FEATURE,
                resident_evidence_drain._EVIDENCE_SCHEDULED_OBSERVATION_FEATURE,
            }
        ),
    )
    if native_shutdown_wait:
        status.capabilities.features.add(resident_evidence_drain._EVIDENCE_SHUTDOWN_WAIT_FEATURE)
    publisher = SimpleNamespace(
        direct_evidence_consumer=lambda: (1, "current"),
        direct_evidence_consumer_attempt=lambda: None,
        current_runtime_status=lambda: status,
        _last_runtime_status=status,
    )
    host = _host(tmp_path)
    host.policy_snapshot_publisher = publisher

    def client(*, payload: bytes, **_values: object) -> bytes:
        batch = json.loads(payload)["request"]["batch"]
        requests.append(batch)
        assert batch["consumer"] == {"resident_generation": 1, "publication": "current"}
        return _batch(
            record_count=0, pages=0, consumer={"totals": {"pages": 0, "records": 0, "failures": 0}, "quiesced": True}
        )

    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))
    wakes = 0

    def wait(_seconds: float) -> bool:
        nonlocal wakes
        wakes += 1
        if wakes == 1:
            assert requests == []
            publisher.current_runtime_status = lambda: None
        else:
            drain._stop.set()
        return drain._stop.is_set()

    monkeypatch.setattr(drain._stop, "wait", wait)
    drain._run()
    assert [batch["shutdown"] for batch in requests] == [False]
    assert drain.stop() is True
    assert [batch["shutdown"] for batch in requests] == [False, True]
    assert "wait_for_quiescence" not in requests[0]
    if native_shutdown_wait:
        assert requests[1]["wait_for_quiescence"] is True
    else:
        assert "wait_for_quiescence" not in requests[1]
