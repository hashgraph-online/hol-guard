"""Durability, retry, recovery, and renewal tests for native snapshots."""

from __future__ import annotations

import json
import time
from pathlib import Path
from threading import Event
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_publisher as publisher_api
from codex_plugin_scanner.guard.native_policy_snapshot import (
    POLICY_SNAPSHOT_ACK_REQUIRES_NEW_GENERATION,
    NativePolicySnapshotPublisher,
)
from codex_plugin_scanner.guard.native_policy_snapshot_publisher_transport import NativePolicySnapshotRetryError
from codex_plugin_scanner.guard.store import GuardStore

from .native_policy_snapshot_test_fixtures import _ack, _DeterministicClock, _status

# Split modules are implementation containers; the compatibility façade imports
# their test functions so the historical test path keeps identical collection.
__test__ = False


def test_lost_ack_retries_identical_payload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"v" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    calls: list[bytes] = []

    def client_request(**kwargs: object) -> bytes | None:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        calls.append(payload)
        return None if len(calls) == 1 else _ack(payload, guard_home=kwargs.get("guard_home"))

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=client_request,
        poll_interval_seconds=0.05,
    )
    publisher.start()
    try:
        assert publisher.wait_until_ready(time.monotonic() + 10.0)
        assert len(calls) >= 2
        assert calls[1] == calls[0]
    finally:
        publisher.close()


def test_floor_only_ack_materializes_strictly_new_generation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"f" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    calls: list[bytes] = []

    def client_request(**kwargs: object) -> bytes:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        calls.append(payload)
        snapshot = json.loads(payload)["request"]["snapshot"]
        if len(calls) == 1:
            return json.dumps(
                {
                    "status": POLICY_SNAPSHOT_ACK_REQUIRES_NEW_GENERATION,
                    "generation": snapshot["generation"],
                    "policy_digest": "d" * 64,
                    "idempotent": False,
                    "resident_generation": 1,
                }
            ).encode()
        return _ack(payload, guard_home=kwargs.get("guard_home"))

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=client_request,
        poll_interval_seconds=0.05,
    )
    try:
        publisher._publish_once()
        snapshot = publisher.current_snapshot()
        assert snapshot is not None
        assert snapshot["generation"] == 2
        assert json.loads(calls[1])["request"]["snapshot"]["generation"] == 2
        assert calls[1] != calls[0]
        assert publisher.is_ready()
    finally:
        publisher.close()


@pytest.mark.parametrize(
    "response",
    (
        {"error": POLICY_SNAPSHOT_ACK_REQUIRES_NEW_GENERATION, "retryable": False},
        {
            "status": POLICY_SNAPSHOT_ACK_REQUIRES_NEW_GENERATION,
            "generation": 1,
            "policy_digest": "d" * 64,
            "idempotent": True,
            "resident_generation": 1,
        },
        {
            "status": POLICY_SNAPSHOT_ACK_REQUIRES_NEW_GENERATION,
            "generation": 1,
            "policy_digest": "d" * 64,
            "idempotent": False,
            "resident_generation": 1,
            "unexpected": True,
        },
    ),
)
def test_floor_recovery_requires_exact_typed_ack(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    response: dict[str, object],
) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"g" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    calls = 0

    def client_request(**_kwargs: object) -> bytes:
        nonlocal calls
        calls += 1
        return json.dumps(response).encode()

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=client_request,
        poll_interval_seconds=0.05,
    )
    try:
        publisher._publish_once()
        assert calls == 1
        assert not publisher.is_ready()
        assert publisher.last_error == "native_policy_snapshot_ack_invalid"
    finally:
        publisher.close()


def test_publisher_surfaces_resident_start_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"s" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))

    def client_request(**_kwargs: object) -> bytes:
        return b'{"error":"native_resident_start_timeout","retryable":false}'

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=client_request,
        poll_interval_seconds=0.05,
    )
    try:
        publisher._publish_once()
        assert not publisher.is_ready()
        assert publisher.last_error == "native_resident_start_timeout"
    finally:
        publisher.close()


def test_publisher_process_restart_reuses_cached_payload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"w" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    first_calls: list[bytes] = []

    def first_client(**kwargs: object) -> bytes:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        first_calls.append(payload)
        return _ack(payload, guard_home=kwargs.get("guard_home"))

    first_publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=first_client,
        poll_interval_seconds=0.05,
    )
    first_publisher.start()
    assert first_publisher.wait_until_ready(time.monotonic() + 10.0)
    first_publisher.close()

    second_calls: list[bytes] = []

    def second_client(**kwargs: object) -> bytes:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        second_calls.append(payload)
        return _ack(payload, guard_home=kwargs.get("guard_home"))

    second_publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=second_client,
        poll_interval_seconds=0.05,
    )
    second_publisher.start()
    try:
        assert second_publisher.wait_until_ready(time.monotonic() + 10.0)
        assert first_calls and second_calls
        assert second_calls[0] == first_calls[0]
    finally:
        second_publisher.close()


@pytest.mark.parametrize("renewal_receipt", ["publish", "standalone", "unavailable"])
def test_renewal_materializes_higher_generation_before_expiry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, renewal_receipt: str
) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"x" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    clock = _DeterministicClock()
    calls: list[bytes] = []
    renewal_plans: list[tuple[object, int]] = []
    native_publish = publisher_api._publish_snapshot_v3
    due_at_ms = int(clock.wall * 1_000) + 25_000

    def publish(**kwargs: Any) -> tuple[dict[str, object], int]:
        receipt = kwargs.pop("renewal_receipt")
        result = native_publish(**kwargs)
        if renewal_receipt == "publish":
            receipt(due_at_ms)
        return result

    def plan(snapshot: dict[str, object], *, observed_at_ms: int, stop_event: Event) -> int | None:
        assert not stop_event.is_set()
        renewal_plans.append((snapshot["generation"], observed_at_ms))
        return due_at_ms if renewal_receipt == "standalone" else None

    monkeypatch.setattr(publisher_api, "_publish_snapshot_v3", publish)
    monkeypatch.setattr("codex_plugin_scanner.guard.native_policy_snapshot_publication.plan_publication_renewal", plan)

    def client_request(**kwargs: object) -> bytes:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        calls.append(payload)
        return _ack(payload, guard_home=kwargs.get("guard_home"))

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=client_request,
        poll_interval_seconds=0.05,
        wall_clock=clock.wall_time,
        monotonic_clock=clock.monotonic_time,
    )
    try:
        publisher._publish_once()
        first = publisher.current_snapshot()
        assert first is not None
        due = publisher._renewal_due_monotonic
        assert due is not None
        assert due < clock.monotonic + 24 * 60 * 60
        expected_native_due = clock.monotonic + due_at_ms / 1_000 - clock.wall
        if renewal_receipt == "unavailable":
            assert due == clock.monotonic + 1.0
        else:
            assert due == pytest.approx(expected_native_due, abs=0.001, rel=0)
        assert renewal_plans == (
            [] if renewal_receipt == "publish" else [(first["generation"], int(clock.wall * 1_000))]
        )

        clock.monotonic = due + 0.001
        clock.wall += 1.0
        publisher._publish_once(renew_after_generation=first["generation"])
        renewed = publisher.current_snapshot()
        assert renewed is not None
        assert renewed["generation"] > first["generation"]
        assert renewed["expires_at_ms"] > first["expires_at_ms"]
        assert len(calls) == 2
    finally:
        publisher.close()


def test_renewal_failure_keeps_barrier_closed_at_expiry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"y" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    clock = _DeterministicClock()
    calls = 0

    def client_request(**kwargs: object) -> bytes | None:
        nonlocal calls
        calls += 1
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        return _ack(payload, guard_home=kwargs.get("guard_home")) if calls == 1 else None

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=client_request,
        poll_interval_seconds=0.05,
        wall_clock=clock.wall_time,
        monotonic_clock=clock.monotonic_time,
    )
    try:
        publisher._publish_once()
        first = publisher.current_snapshot()
        assert first is not None
        publisher._publish_once(renew_after_generation=first["generation"])
        assert publisher.is_ready()
        clock.wall = first["expires_at_ms"] / 1_000
        assert not publisher.is_ready()
    finally:
        publisher.close()


def test_renewal_retry_reuses_candidate_with_bounded_backoff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"q" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    clock = _DeterministicClock()
    calls: list[bytes] = []

    def client_request(**kwargs: object) -> bytes | None:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        calls.append(payload)
        return _ack(payload, guard_home=kwargs.get("guard_home")) if len(calls) != 2 else None

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=client_request,
        poll_interval_seconds=0.05,
        wall_clock=clock.wall_time,
        monotonic_clock=clock.monotonic_time,
    )
    try:
        publisher._publish_once()
        first = publisher.current_snapshot()
        assert first is not None
        publisher._publish_once(renew_after_generation=first["generation"])
        retry_at = publisher._retry_not_before_monotonic
        assert retry_at is not None
        assert clock.monotonic < retry_at <= clock.monotonic + 0.2
        clock.monotonic = retry_at + 0.001
        publisher._publish_once(renew_after_generation=first["generation"])
        renewed = publisher.current_snapshot()
        assert renewed is not None
        assert renewed["generation"] > first["generation"]
        assert len(calls) == 3
        assert calls[2] == calls[1]
    finally:
        publisher.close()


@pytest.mark.parametrize("reset_in_flight", [False, True])
def test_native_retry_timing_matches_the_recorded_failure_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reset_in_flight: bool
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (b"q" * 32, "master-id"))
    clock = _DeterministicClock()
    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        poll_interval_seconds=0.25,
        wall_clock=clock.wall_time,
        monotonic_clock=clock.monotonic_time,
    )
    code = "native_provider_catalog_changed"
    receipt = NativePolicySnapshotRetryError.from_receipt(code, [4, 0.5, 0.009115219116210938])
    assert receipt is not None

    def fail(**kwargs: object) -> Any:
        assert kwargs["retry_timing"] == (4, 0.25)
        if reset_in_flight:
            publisher.request_publish()
        raise receipt

    monkeypatch.setattr(publisher_api, "_publish_snapshot_v3", fail)
    publisher._failure_count = 3
    try:
        publisher._publish_once()
        assert publisher.last_error == code
        retry_at = publisher._retry_not_before_monotonic
        assert retry_at is not None
        if reset_in_flight:
            assert publisher._failure_count == 1
            assert clock.monotonic + 0.25 <= retry_at < clock.monotonic + 0.3125
        else:
            assert publisher._failure_count == 4
            assert retry_at == clock.monotonic + 0.5 + 0.009115219116210938
    finally:
        publisher.close()
