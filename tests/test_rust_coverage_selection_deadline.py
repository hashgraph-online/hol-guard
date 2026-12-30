"""Hard wall-clock deadline for the Rust coverage selector CLI."""

from __future__ import annotations

import signal
import socket
import sys
import threading
import time
from contextlib import suppress
from types import SimpleNamespace

import pytest

from scripts.ci import rust_coverage_reports as reports

RUN_ID = 7


@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="The hard selector alarm is a POSIX CLI guard")
def test_cli_selection_alarm_restores_handler_and_never_replaces_active_timer():
    previous = signal.getsignal(signal.SIGALRM)

    def custom_handler(_signum, _frame):
        pytest.fail("An unrelated timer fired")

    signal.signal(signal.SIGALRM, custom_handler)
    try:
        with reports._cli_selection_wall_clock():
            assert signal.getsignal(signal.SIGALRM) != custom_handler
            assert signal.getitimer(signal.ITIMER_REAL)[0] > 0
        assert signal.getsignal(signal.SIGALRM) == custom_handler
        assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
        with pytest.raises(RuntimeError, match="synthetic"), reports._cli_selection_wall_clock():
            raise RuntimeError("synthetic")
        assert signal.getsignal(signal.SIGALRM) == custom_handler
        assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)

        signal.setitimer(signal.ITIMER_REAL, 10.0)
        with (
            pytest.raises(reports.api.ShardWaitError, match="active process timer"),
            reports._cli_selection_wall_clock(),
        ):
            pytest.fail("An existing process timer must remain untouched")
        assert signal.getsignal(signal.SIGALRM) == custom_handler
        assert signal.getitimer(signal.ITIMER_REAL)[0] > 0
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def test_cli_selection_alarm_preserves_non_posix_fallback(monkeypatch):
    monkeypatch.setattr(reports, "signal", SimpleNamespace())
    with reports._cli_selection_wall_clock():
        assert reports.SELECTION_TIMEOUT_SECONDS == 300.0


@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="The hard selector alarm is a POSIX CLI guard")
def test_cli_selection_alarm_interrupts_a_trickling_response_without_replay_or_ids(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["rust_coverage_reports", "select"])
    monkeypatch.setattr(reports, "SELECTION_TIMEOUT_SECONDS", 0.15)
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/repo")
    monkeypatch.setenv("GITHUB_RUN_ID", str(RUN_ID))
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "action-output"))
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-read-token")
    reader, writer = socket.socketpair()
    # Each individual read can succeed before its socket timeout, but the
    # complete body never finishes until the writer closes. No external IO.
    stop = threading.Event()
    sent = threading.Event()
    calls = []

    def trickle():
        for _ in range(75):
            if stop.is_set():
                return
            try:
                writer.sendall(b" ")
                sent.set()
            except OSError:
                return
            stop.wait(0.02)
        with suppress(OSError):
            writer.shutdown(socket.SHUT_WR)

    class Response:
        status = 200

        def __enter__(self):
            self.stream = reader.makefile("rb")
            return self

        def __exit__(self, *_):
            self.stream.close()

        def read(self, size):
            return self.stream.read(size)

    def open_response(_request, *, timeout):
        calls.append(timeout)
        reader.settimeout(timeout)
        return Response()

    monkeypatch.setattr(reports.api.urllib.request, "build_opener", lambda *_: SimpleNamespace(open=open_response))
    producer = threading.Thread(target=trickle, daemon=True)
    producer.start()
    previous = signal.getsignal(signal.SIGALRM)
    try:
        assert sent.wait(1.0)
        start = time.monotonic()
        with pytest.raises(reports.api.ShardWaitError, match="Timed out selecting complete Rust coverage"):
            reports.main()
        elapsed = time.monotonic() - start
        assert elapsed < 1.0
        assert len(calls) == 1
        assert not (tmp_path / "rust-coverage-selection.json").exists()
        assert not (tmp_path / "action-output").exists()
        assert signal.getsignal(signal.SIGALRM) == previous
        assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
    finally:
        stop.set()
        reader.close()
        writer.close()
        producer.join(timeout=1.0)
    assert not producer.is_alive()


@pytest.mark.skipif(not hasattr(signal, "pthread_sigmask"), reason="POSIX signal mask guard")
def test_cli_selection_alarm_does_not_override_an_inherited_blocked_mask():
    previous_handler = signal.getsignal(signal.SIGALRM)
    previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})
    try:
        with pytest.raises(reports.api.ShardWaitError, match="alarm is blocked"), reports._cli_selection_wall_clock():
            pytest.fail("Cannot claim a wall-clock deadline when the signal is blocked")
        assert signal.SIGALRM in signal.pthread_sigmask(signal.SIG_BLOCK, [])
        assert signal.getsignal(signal.SIGALRM) == previous_handler
        assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


def test_cli_selection_alarm_refuses_unknown_prior_handler(monkeypatch):
    def forbidden(*_):
        pytest.fail("Cannot restore an unknown signal handler")

    monkeypatch.setattr(
        reports,
        "signal",
        SimpleNamespace(
            SIGALRM=1,
            ITIMER_REAL=2,
            getitimer=lambda _: (0.0, 0.0),
            getsignal=lambda _: None,
            setitimer=forbidden,
            signal=forbidden,
        ),
    )
    with pytest.raises(reports.api.ShardWaitError, match="unknown signal handler"), reports._cli_selection_wall_clock():
        pytest.fail("Cannot claim a deadline without preserving the old handler")
