"""Runtime requests must be built after the status probe consumes its budget."""

from __future__ import annotations

import pytest

from codex_plugin_scanner.guard.mdm import runtime_request


def test_runtime_answer_builds_a_callable_request_after_the_status_check(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_runtime

    order: list[str] = []
    sent: list[str] = []

    def status(**_kwargs: object) -> SimpleNamespace:
        order.append("status")
        return SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path="/runtime"),
            capabilities=SimpleNamespace(features=("feature",)),
        )

    def run(_path: str, _args: tuple[str, ...], *, input_text: str, **_kwargs: object) -> str:
        sent.append(input_text)
        return '{"ok": true}'

    monkeypatch.setattr(native_runtime, "native_runtime_status", status)
    monkeypatch.setattr(native_runtime, "_run_native_process", run)

    def build() -> dict[str, object]:
        order.append("build")
        return {"a": 1}

    answer = runtime_request.runtime_answer("feature", "command", build, output_limit=64, timeout_seconds=1.0)

    assert answer == {"ok": True}
    assert order == ["status", "build"]
    assert sent == ['{"a": 1}']
    assert (
        runtime_request.runtime_answer("feature", "command", lambda: None, output_limit=64, timeout_seconds=1.0) is None
    )
    assert sent == ['{"a": 1}']
