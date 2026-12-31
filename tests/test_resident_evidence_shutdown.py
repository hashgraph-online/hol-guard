from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import resident_evidence_drain
from codex_plugin_scanner.guard.resident_evidence_drain import ResidentEvidenceDrain
from tests.resident_evidence_drain_support import _batch, _host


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
    cursor = {"epoch": "e1", "totals": totals}
    if projected:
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


def test_unbound_shutdown_requires_a_confirmed_final_page(tmp_path: Path) -> None:
    replies = iter(
        [
            None,
            _batch(record_count=1, failed=True),
            _batch(record_count=0, legacy_quiesced=False),
            _batch(record_count=2),
        ]
    )
    drain = ResidentEvidenceDrain(_host(tmp_path), transport=lambda: (tmp_path / "runtime", lambda **_: next(replies)))
    assert drain.stop()
    assert (drain.records, drain.failures) == (3, 2)


def test_native_shutdown_cannot_claim_quiescence_without_a_transport(tmp_path: Path) -> None:
    host = _host(tmp_path)
    host.policy_snapshot_publisher = SimpleNamespace(direct_evidence_consumer=lambda: (17, "b" * 32))
    drain = ResidentEvidenceDrain(host, transport=lambda: None)
    assert drain.stop(timeout_seconds=0) is False


def test_legacy_batch_reconciles_unobserved_native_totals(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.mdm import runtime_request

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
    calls = []

    def project(feature, command, request, **options):
        assert (feature, command) == ("native-hook-evidence-cursor-v1", "hook-edge-handoff")
        assert options["deadline"] and options["allow_bundled_helper"]
        calls.append(request)
        return {"delta": {"pages": 1, "records": 3, "failures": 0}, "cursor": {"epoch": "e1", "totals": later}}

    monkeypatch.setattr(runtime_request, "runtime_answer", project)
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
    assert calls == [
        {
            "evidence_cursor": {
                "previous": {"epoch": "e1", "totals": before},
                "current": {"epoch": "e1", "totals": later},
            }
        }
    ]


def test_unconfirmed_delta_cannot_advance_or_prove_shutdown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.mdm import runtime_request

    before = {"pages": 1, "records": 2, "failures": 0}
    later = {"pages": 2, "records": 5, "failures": 0}
    host = _host(tmp_path)
    executable = tmp_path / "runtime"
    host.policy_snapshot_publisher = SimpleNamespace(
        _last_runtime_status=SimpleNamespace(
            identity=SimpleNamespace(path=executable),
            capabilities=SimpleNamespace(features=[resident_evidence_drain.EVIDENCE_CONSUMER_FEATURE]),
        ),
        direct_evidence_consumer=lambda: (17, "a" * 32),
    )
    page = _batch(record_count=0, pages=0, consumer={"totals": later, "quiesced": True})
    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, lambda **_: page))
    assert drain._observe_native_totals("e1", before, 12.0)
    for reply in (None, {"delta": later, "cursor": {"epoch": "stale", "totals": later}}):
        monkeypatch.setattr(runtime_request, "runtime_answer", lambda *args, result=reply, **kwargs: result)
        drain.drain_once(deadline_monotonic=time.monotonic() + 1)
        assert drain._consumer_totals == {"epoch": "e1", "totals": before}
        assert not drain._consumer_quiesced
        assert (drain.pages, drain.records) == (1, 2)


@pytest.mark.parametrize("bad", [False, -1, 2**64, 2.0])
def test_invalid_native_counter_cannot_certify_shutdown(tmp_path: Path, bad: object) -> None:
    drain = ResidentEvidenceDrain(_host(tmp_path))
    totals = {"pages": 1, "records": 2, "failures": 0}
    cursor = {"epoch": "e1", "totals": totals}
    invalid = {**totals, "records": bad}
    assert not drain._apply_observation({"delta": invalid, "cursor": cursor, "quiesced": True})
    assert not drain._apply_observation({"delta": totals, "cursor": {**cursor, "totals": invalid}, "quiesced": True})
    assert not drain._observe_native_totals("e1", invalid, 12.0)
    assert drain._consumer_totals is None
    assert not drain._consumer_quiesced
    assert (drain.pages, drain.records, drain.failures) == (0, 0, 0)


@pytest.mark.parametrize(
    ("reply", "quiet"),
    [
        (None, False),
        (_batch(record_count=0, pages=0), False),
        (_batch(record_count=0, pages=0, legacy_quiesced=True), True),
        (_batch(record_count=0, pages=0, legacy_quiesced=True, failed=True), False),
        (_batch(record_count=0, pages=0, legacy_quiesced=True, store_fatal={"id": "fatal"}), False),
        (_batch(record_count=0, pages=0, legacy_quiesced=True, native_totals=None), False),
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


def test_legacy_shutdown_cannot_drop_a_nonzero_cursor_in_the_same_epoch(tmp_path: Path) -> None:
    host = _host(tmp_path)
    executable = tmp_path / "runtime"
    host.policy_snapshot_publisher = SimpleNamespace(
        _last_runtime_status=SimpleNamespace(
            identity=SimpleNamespace(path=executable),
            capabilities=SimpleNamespace(features=[resident_evidence_drain.EVIDENCE_CONSUMER_FEATURE]),
        ),
        direct_evidence_consumer_attempt=lambda: ("a" * 32, 17),
    )
    replies = iter(
        [
            _batch(record_count=0, pages=0, legacy_quiesced=True),
            _batch(record_count=0, pages=0, legacy_quiesced=True, epoch="e2"),
        ]
    )
    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, lambda **_: next(replies)))
    assert drain._observe_native_totals("e1", {"pages": 1, "records": 2, "failures": 0}, 12.0)
    drain.drain_once(deadline_monotonic=time.monotonic() + 1)
    assert drain._consumer_quiesced is False
    assert drain.stop()
    assert (drain.pages, drain.records) == (1, 2)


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
