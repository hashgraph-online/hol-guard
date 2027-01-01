"""A migration that keeps failing leaves the authority lock free between tries."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import extension_control_host
from codex_plugin_scanner.guard.workers.host import WorkerHost


@pytest.fixture
def clock(monkeypatch):
    now = SimpleNamespace(value=1000.0)
    monkeypatch.setattr(extension_control_host.time, "monotonic", lambda: now.value)
    return now


def _delay(retry, clock):
    return round(retry._retry_at - clock.value, 3)


def test_repeated_failures_wait_longer_up_to_a_bound(clock):
    retry = extension_control_host.MigrationRetry()
    delays = []
    for _ in range(6):
        retry.failed(1.0)
        delays.append(_delay(retry, clock))
    assert delays == [5.0, 15.0, 45.0, 120.0, 120.0, 120.0]
    retry.busy()
    assert _delay(retry, clock) == 0.25
    retry.succeeded()
    assert not retry.waiting()
    retry.failed(1.0)
    assert _delay(retry, clock) == 5.0


def test_a_slow_attempt_waits_at_least_as_long_as_it_held_the_lock(clock):
    retry = extension_control_host.MigrationRetry()
    retry.failed(60.0)
    assert _delay(retry, clock) == 60.0
    retry.failed(500.0)
    assert _delay(retry, clock) == 120.0


def test_the_worker_retry_loop_skips_attempts_while_it_waits(clock, monkeypatch):
    attempts = []
    outcome = SimpleNamespace(admitted=False, busy=False)

    def migrate(store, *, on_phase=None, on_busy=None):
        attempts.append(clock.value)
        if outcome.busy:
            on_busy()
        return outcome.admitted

    monkeypatch.setattr(extension_control_host, "migrate_installed_authority", migrate)
    host = object.__new__(WorkerHost)
    host.store = object()
    host._installed_authority_admitted = False
    host._installed_authority_retry = None
    for _ in range(20):
        host._admit_installed_release()
        clock.value += 10.0
    # Ten seconds apart before; 5, 15, 45 and then 120 seconds apart now.
    assert [at - 1000.0 for at in attempts] == [0.0, 10.0, 30.0, 80.0]
    clock.value += 200.0
    outcome.busy = True
    host._admit_installed_release()
    host._admit_installed_release()
    assert len(attempts) == 6
    outcome.admitted = True
    host._admit_installed_release()
    host._admit_installed_release()
    assert len(attempts) == 7 and host._installed_authority_admitted
