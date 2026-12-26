"""Retired Python stdio read fixture, retained for the legacy timeout tests."""

from __future__ import annotations

import io
import queue
import select
import threading
from typing import Any


class ProxyIoTimeoutError(TimeoutError):
    def __init__(self, *, source: str, timeout_seconds: float) -> None:
        super().__init__(f"timeout waiting for {source}")
        self.source = source
        self.timeout_seconds = timeout_seconds


def _stream_fileno(stream: Any) -> int | None:
    try:
        fileno = stream.fileno()
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        return None
    return fileno if isinstance(fileno, int) and fileno >= 0 else None


def _readline_with_timeout(
    stream: Any,
    timeout_seconds: float,
    *,
    source: str,
    allow_background_wait: bool = True,
) -> str:
    fileno = None if allow_background_wait else _stream_fileno(stream)
    if fileno is not None:
        try:
            ready, _, _ = select.select([fileno], [], [], timeout_seconds)
        except (OSError, ValueError) as exc:
            raise ProxyIoTimeoutError(source=source, timeout_seconds=timeout_seconds) from exc
        if not ready:
            raise ProxyIoTimeoutError(source=source, timeout_seconds=timeout_seconds)
        return stream.readline()
    if not allow_background_wait:
        if isinstance(stream, io.StringIO):
            return stream.readline()
        raise ProxyIoTimeoutError(source=source, timeout_seconds=timeout_seconds)
    result_queue: queue.Queue[tuple[bool, str | BaseException]] = queue.Queue(maxsize=1)

    def _reader() -> None:
        try:
            result_queue.put((True, stream.readline()))
        except BaseException as exc:  # pragma: no cover - surfaced through queue
            result_queue.put((False, exc))

    threading.Thread(target=_reader, daemon=True).start()
    try:
        ok, result = result_queue.get(timeout=timeout_seconds)
    except queue.Empty as exc:
        raise ProxyIoTimeoutError(source=source, timeout_seconds=timeout_seconds) from exc
    if ok:
        return result if isinstance(result, str) else ""
    if isinstance(result, BaseException):
        raise result
    raise RuntimeError("guard_proxy_io_failed")
