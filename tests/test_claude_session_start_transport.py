from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import (
    claude_hook_entry,
    native_claude_session_start_transport,
    native_daemon_manage,
    native_runtime,
)
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.guard.native_claude_session_start_transport import claude_session_start


@pytest.mark.parametrize(
    ("supported", "reply"),
    [(False, None), (True, {"status": "compatibility"})],
)
def test_legacy_transport_defers_only_before_effects(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, supported: bool, reply: dict[str, str] | None
) -> None:
    monkeypatch.setattr(runtime_request, "runtime_offers", lambda _feature, **_kwargs: supported)
    monkeypatch.setattr(native_daemon_manage, "_default_guard_daemon_start_timeout", lambda: 5.0)
    captured = []

    def dispatch(op: str, guard_home: Path, *, args: Callable[[], dict[str, object]], **kwargs: Any):
        assert op == "claude_session_start"
        assert guard_home == tmp_path
        assert kwargs["allow_windows_breakaway"] is True
        assert kwargs["extra_features"] == ("claude-session-start-managed-v1",)
        captured.append(args())
        return reply

    monkeypatch.setattr(native_daemon_manage, "_daemon_manage", dispatch)
    assert claude_session_start(tmp_path, lambda: {"argv": ["fixture"]}) == (None, None)
    assert captured == ([{"argv": ["fixture"]}] if supported else [])


def test_force_admitted_version_mismatch_defers_before_launch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=object(),
        capabilities=SimpleNamespace(runtime_version="0.0.0", features=("claude-session-start-managed-v1",)),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_kwargs: status)
    monkeypatch.setattr(native_daemon_manage, "_daemon_manage", lambda *_args, **_kwargs: pytest.fail("launched"))
    assert claude_session_start(tmp_path, lambda: pytest.fail("captured")) == (None, None)


def test_compatibility_reuses_prepared_launch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(runtime_request, "runtime_offers", lambda _feature, **_kwargs: True)
    monkeypatch.setattr(native_daemon_manage, "_default_guard_daemon_start_timeout", lambda: 5.0)
    configuration = {"launch": {"fixture": True}}
    preparations = []
    clock = SimpleNamespace(now=1.0)
    monkeypatch.setattr(native_claude_session_start_transport, "time", SimpleNamespace(monotonic=lambda: clock.now))

    def prepare(guard_home: Path, *, home_dir: Path | None) -> dict[str, object]:
        assert guard_home == tmp_path
        assert home_dir is None
        preparations.append(guard_home)
        return configuration

    def dispatch(op: str, guard_home: Path, **kwargs: Any) -> dict[str, str]:
        assert guard_home == tmp_path
        if op == "claude_session_start":
            assert kwargs["deadline"] == 6.0
            assert kwargs["extra"]() is configuration
            assert kwargs["args"]() == {"argv": ["fixture"]}
            return {"status": "compatibility"}
        assert op == "ensure"
        assert kwargs["extra"] is configuration
        assert kwargs["deadline"] == 25.0
        return {"url": "http://127.0.0.1:1"}

    monkeypatch.setattr(native_daemon_manage, "_ensure_request_extra", prepare)
    monkeypatch.setattr(native_daemon_manage, "_daemon_manage", dispatch)
    output, resume = claude_session_start(tmp_path, lambda: {"argv": ["fixture"]})
    assert output is None
    assert resume is not None
    clock.now = 20.0
    assert resume() == "http://127.0.0.1:1"
    assert preparations == [tmp_path]


def test_unconfirmed_preparation_cannot_launch_through_compatibility(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(runtime_request, "runtime_offers", lambda _feature, **_kwargs: True)
    monkeypatch.setattr(native_daemon_manage, "_default_guard_daemon_start_timeout", lambda: 5.0)
    monkeypatch.setattr(native_daemon_manage, "_ensure_request_extra", lambda *_args, **_kwargs: {"launch": {}})

    def dispatch(*_args: object, extra: Callable[[], dict[str, object]], **_kwargs: object) -> None:
        extra()

    monkeypatch.setattr(native_daemon_manage, "_daemon_manage", dispatch)
    with pytest.raises(RuntimeError, match="did not confirm"):
        claude_session_start(tmp_path, lambda: pytest.fail("facts were not sent"))


@pytest.mark.parametrize("reply", [None, {"status": "completed"}, {"status": "unknown"}])
def test_frozen_session_start_never_replays_an_ambiguous_reply(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, reply: dict[str, str] | None
) -> None:
    from codex_plugin_scanner.guard import native_harness_client

    monkeypatch.setattr(runtime_request, "runtime_offers", lambda _feature, **_kwargs: True)
    monkeypatch.setattr(native_daemon_manage, "_default_guard_daemon_start_timeout", lambda: 5.0)
    monkeypatch.setattr(native_harness_client, "wire_context", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(native_harness_client, "ask", lambda *_args, **_kwargs: pytest.fail("legacy replay"))

    def dispatch(*_args: object, args: Callable[[], dict[str, object]], **_kwargs: object):
        assert args()["argv"] == [str(tmp_path), str(Path.home())]
        return reply

    monkeypatch.setattr(native_daemon_manage, "_daemon_manage", dispatch)
    with pytest.raises(RuntimeError, match="did not confirm"):
        claude_hook_entry.run_frozen_claude_hook(
            [claude_hook_entry.CLAUDE_GUARD_SESSION_START_HOOK_MARKER, str(tmp_path), str(Path.home())]
        )


@pytest.mark.parametrize("include_workspace", [False, True])
def test_frozen_session_start_preserves_paths_and_prints_only_native_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], include_workspace: bool
) -> None:
    from codex_plugin_scanner.guard import native_harness_client

    monkeypatch.setattr(runtime_request, "runtime_offers", lambda _feature, **_kwargs: True)
    monkeypatch.setattr(native_daemon_manage, "_default_guard_daemon_start_timeout", lambda: 5.0)
    monkeypatch.setattr(native_harness_client, "wire_context", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(native_harness_client, "ask", lambda *_args, **_kwargs: pytest.fail("legacy replay"))
    maintenance: list[Path] = []
    monkeypatch.setattr(native_daemon_manage, "_schedule_maintenance", maintenance.append)
    monkeypatch.setattr(
        native_daemon_manage, "_ensure_request_extra", lambda *_args, **_kwargs: {"background_maintenance": True}
    )
    guard_home = tmp_path / "guard 'home' $value 雪 "
    argv = [str(guard_home), str(tmp_path / 'home "quoted"')]
    if include_workspace:
        argv.append(str(tmp_path / "-workspace `name` "))

    def dispatch(
        *_args: object, args: Callable[[], dict[str, object]], extra: Callable[[], dict[str, object]], **_kwargs: object
    ) -> dict[str, str]:
        assert args()["argv"] == argv
        assert extra()["background_maintenance"] is True
        return {"status": "completed", "output": "native context"}

    monkeypatch.setattr(native_daemon_manage, "_daemon_manage", dispatch)
    assert (
        claude_hook_entry.run_frozen_claude_hook([claude_hook_entry.CLAUDE_GUARD_SESSION_START_HOOK_MARKER, *argv]) == 0
    )
    assert capsys.readouterr().out == "native context\n"
    assert maintenance == [guard_home]
