"""Read marks are written in batches that fit one native store message."""

from __future__ import annotations

from collections.abc import Mapping

from codex_plugin_scanner.guard import store_read_state
from codex_plugin_scanner.guard.store_read_state import StoreReadStateMixin


class _FakeStore(StoreReadStateMixin):
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []

    def _native_store_call(self, method: str, args: Mapping[str, object]) -> object:
        self.calls.append((method, dict(args)))
        return None


def test_marks_go_in_batches_that_each_fit_one_message(monkeypatch) -> None:
    monkeypatch.setattr(store_read_state, "_BATCH_BYTES", 20)
    store = _FakeStore()
    store.mark_requests_read(["aaaa", "bbbb", "cccc", "dddd"])
    batches = [args["request_ids"] for _method, args in store.calls]
    assert batches == [["aaaa", "bbbb"], ["cccc", "dddd"]]
    assert len({args["now"] for _method, args in store.calls}) == 1


def test_no_marks_sends_nothing() -> None:
    store = _FakeStore()
    store.mark_requests_read([])
    assert store.calls == []
