"""How the daemon's hook repair decides whether the home is an explicit override."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import runtime_artifact_reconciliation as reconciliation
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.shim_refresh import ShimRefreshResult


class _Store:
    def __init__(self, guard_home: Path) -> None:
        self.guard_home = guard_home

    def list_managed_installs(self) -> list[dict[str, object]]:
        return [{"harness": "codex", "active": True}]

    def get_managed_install(self, _harness: str) -> dict[str, object] | None:
        return {"harness": "codex", "active": True}


def _use_home(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # `Path.home()` reads USERPROFILE on Windows, so patch it rather than HOME.
    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: home))


def _observe_repair_contexts(
    store: _Store,
    monkeypatch: pytest.MonkeyPatch,
) -> list[HarnessContext]:
    observed: list[HarnessContext] = []
    calls = {"count": 0}

    def verify(_installs: object, _store: object) -> dict[str, bool]:
        calls["count"] += 1
        return {"codex": calls["count"] > 1}

    def apply(
        _command: str,
        _harness: str,
        _install_all: bool,
        context: HarnessContext,
        _store: object,
        _workspace: str | None,
        _now: str,
    ) -> None:
        observed.append(context)

    monkeypatch.setattr(reconciliation, "_live_hook_verification", verify)
    monkeypatch.setattr(reconciliation, "apply_managed_install", apply)
    return observed


def test_daemon_reconcile_reinstalls_hooks_for_the_current_home_without_pinning_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A daemon start must write the hooks `doctor` and `repair` expect.

    The reconcile pass hands its own resolved home down to the hook repair. When
    that marked the user's own home as an explicit override, the Codex fallback
    gained `--home` and `--guard-home`, `doctor codex` reported a fallback
    mismatch, and every repair was undone by the next daemon start.
    """

    home = tmp_path / "home"
    home.mkdir()
    _use_home(home, monkeypatch)
    store = _Store(home / ".hol-guard")
    observed = _observe_repair_contexts(store, monkeypatch)
    monkeypatch.setattr(
        reconciliation,
        "refresh_stale_harness_shims",
        lambda **_kwargs: ShimRefreshResult(refreshed=(), unchanged=(), errors=()),
    )
    monkeypatch.setattr(reconciliation, "rebind_stale_cursor_hooks", lambda *_args, **_kwargs: {"rebound": False})
    monkeypatch.setattr(reconciliation, "_package_shim_pass", lambda _context: {})

    reconciliation.reconcile_runtime_artifacts(store, home_dir=home)

    assert [context.home_override_explicit for context in observed] == [False]
    assert observed[0].home_dir == home.resolve()


def test_hook_repair_marks_the_home_explicit_only_for_another_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _use_home(home, monkeypatch)

    other_home = tmp_path / "other"
    observed = _observe_repair_contexts(_Store(other_home / ".hol-guard"), monkeypatch)
    reconciliation.repair_failing_managed_harness_hooks(_Store(other_home / ".hol-guard"), home_dir=other_home)
    assert [context.home_override_explicit for context in observed] == [True]

    # The CLI keeps a `--guard-home` beside the user's own home implicit too, so
    # reconcile writes the same hooks `doctor --guard-home` expects.
    observed = _observe_repair_contexts(_Store(tmp_path / "custom-guard"), monkeypatch)
    reconciliation.repair_failing_managed_harness_hooks(_Store(tmp_path / "custom-guard"), home_dir=home)
    assert [context.home_override_explicit for context in observed] == [False]
