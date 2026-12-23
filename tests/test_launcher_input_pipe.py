"""Benign launcher-input deadline coverage."""

from __future__ import annotations

import os
import threading
import time
from contextlib import suppress

from codex_plugin_scanner.guard.launcher_input_pipe import open_pipe_writer, write_to_pipe


def test_pipe_delivers_health_payload_entirely() -> None:
    data = b"synthetic report facts " * 8_192
    read_end, write_end = os.pipe()
    received = bytearray()

    def read() -> None:
        while part := os.read(read_end, 65_536):
            received.extend(part)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    try:
        assert write_to_pipe(open_pipe_writer(write_end), data, deadline=time.monotonic() + 5, stop_event=None)
    finally:
        os.close(write_end)
        reader.join(5)
        os.close(read_end)
    assert not reader.is_alive()
    assert bytes(received) == data


def test_bounded_writes_stop_before_committing_a_partial_input() -> None:
    ask_stop = threading.Event()
    chunks: list[bytes] = []

    def once(data: memoryview) -> int:
        chunks.append(bytes(data[:4]))
        ask_stop.set()
        return 4

    assert not write_to_pipe(
        once, b"synthetic header with missing tail", deadline=time.monotonic() + 5, stop_event=ask_stop
    )
    assert chunks == [b"synt"]


def test_saturated_pipe_respects_budget_without_reader_thread() -> None:
    read_end, write_end = os.pipe()
    try:
        writer = open_pipe_writer(write_end)
        now = time.monotonic()
        assert not write_to_pipe(writer, b"0" * 1_000_000, deadline=now + 0.06, stop_event=None)
        elapsed = time.monotonic() - now
        # Give slow CI runners generous scheduler slack without permitting a blocked write.
        assert 0.05 <= elapsed < 1.25
    finally:
        with suppress(OSError):
            os.close(write_end)
            os.close(read_end)
