"""Scoped launcher digest streams preserve ordinary pool leases and bounds."""

from __future__ import annotations

import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from codex_plugin_scanner.guard import native_resident_client_pool as pool_module


@pytest.fixture
def synthetic_pool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    clients = []

    class Client:
        def __init__(self, *, expected_runtime_sha256=None, **_kwargs):
            self._expected_runtime_sha256 = expected_runtime_sha256
            self._process = SimpleNamespace(poll=lambda: None if not self.closed else 0)
            self.closed = False
            self.requests = []
            self.allow_starts = []
            clients.append(self)

        def request(self, payload, *, deadline_monotonic, allow_start=True):
            assert not self.closed
            self.requests.append(payload)
            self.allow_starts.append(allow_start)
            return payload

        def close(self, **_kwargs):
            self.closed = True
            return True

    monkeypatch.setattr(pool_module, "_PersistentNativeClient", Client)
    pool = pool_module._PersistentNativeClientPool(
        executable=tmp_path / "runtime", state_dir=tmp_path / "native-runtime", environment={}
    )
    try:
        yield pool, clients
    finally:
        pool.close()


def test_bound_stream_does_not_borrow_or_close_existing_generic_lease(synthetic_pool, monkeypatch) -> None:
    pool, clients = synthetic_pool
    monkeypatch.setattr(pool_module, "_MAX_PERSISTENT_CLIENTS", 2)
    deadline = time.monotonic() + 1
    assert pool.request(b"old", deadline_monotonic=deadline) == b"old"
    (generic,) = clients
    digest = "a" * 64
    assert pool.request(b"headless", deadline_monotonic=deadline, expected_runtime_sha256=digest) == b"headless"
    assert pool.request(b"fallback", deadline_monotonic=deadline, expected_runtime_sha256=digest) == b"fallback"
    _, bound = clients
    assert generic.requests == [b"old"] and not generic.closed
    assert bound.requests == [b"headless", b"fallback"]
    assert bound._expected_runtime_sha256 == digest and not bound.closed
    assert pool.request(b"ordinary", deadline_monotonic=deadline) == b"ordinary"
    assert generic.requests == [b"old"] and not generic.closed
    assert bound.requests == [b"headless", b"fallback", b"ordinary"]
    assert bound.allow_starts == [True, True, False]
    bound._process.poll = lambda: 0
    assert pool.request(b"ordinary-after-exit", deadline_monotonic=deadline) == b"ordinary-after-exit"
    assert generic.requests == [b"old", b"ordinary-after-exit"]
    assert bound.requests == [b"headless", b"fallback", b"ordinary"]


def test_bound_admission_preserves_cap_and_last_lease(synthetic_pool, monkeypatch) -> None:
    pool, clients = synthetic_pool
    monkeypatch.setattr(pool_module, "_MAX_PERSISTENT_CLIENTS", 1)
    assert pool.request(b"old", deadline_monotonic=time.monotonic() + 1) == b"old"
    (generic,) = clients
    assert pool.request(b"bound", deadline_monotonic=time.monotonic() + 0.01, expected_runtime_sha256="b" * 64) is None
    assert len(clients) == 1 and not generic.closed
    assert generic.requests == [b"old"]
    monkeypatch.setattr(pool_module, "_MAX_PERSISTENT_CLIENTS", 2)
    assert pool.request(b"expired", deadline_monotonic=time.monotonic() - 1, expected_runtime_sha256="b" * 64) is None
    assert len(clients) == 1 and not generic.closed


def test_bound_admission_retires_older_bound_not_generic_at_capacity(synthetic_pool, monkeypatch) -> None:
    pool, clients = synthetic_pool
    monkeypatch.setattr(pool_module, "_MAX_PERSISTENT_CLIENTS", 2)
    deadline = time.monotonic() + 1
    assert pool.request(b"old", deadline_monotonic=deadline) == b"old"
    assert pool.request(b"first", deadline_monotonic=deadline, expected_runtime_sha256="a" * 64) == b"first"
    generic, first = clients
    assert pool.request(b"second", deadline_monotonic=deadline, expected_runtime_sha256="b" * 64) == b"second"
    second = clients[2]
    assert first.closed and not generic.closed and not second.closed
    assert len(pool._clients) == 2
    assert generic.requests == [b"old"] and second.requests == [b"second"]
