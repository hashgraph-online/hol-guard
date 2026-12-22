"""How the daemon's hook repair decides whether the home is an explicit override."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import codex_harness_client, native_harness_client, native_install_facts
from codex_plugin_scanner.guard import runtime_artifact_reconciliation as reconciliation
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.shim_refresh import ShimRefreshResult


class _Store:
    guard_source = "test"

    def __init__(self, guard_home: Path) -> None:
        self.guard_home = guard_home

    def list_managed_installs(self) -> list[dict[str, object]]:
        return [{"harness": "codex", "active": True}]


def _use_home(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # `Path.home()` reads USERPROFILE on Windows, so patch it rather than HOME.
    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: home))


def _observe_repair_contexts(
    monkeypatch: pytest.MonkeyPatch,
) -> list[HarnessContext]:
    observed: list[HarnessContext] = []

    def reconcile(op: str, context: HarnessContext, **_fields: object) -> dict[str, object]:
        assert op == "reconcile_managed_hooks"
        observed.append(context)
        return {"repaired": ["codex"], "failed": []}

    monkeypatch.setattr(native_install_facts, "install_facts", lambda *_args: {})
    monkeypatch.setattr(codex_harness_client, "live_hook_fields", lambda _context: ({}, 10.0))
    monkeypatch.setattr(native_harness_client, "ask", reconcile)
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
    observed = _observe_repair_contexts(monkeypatch)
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


def test_hook_repair_keeps_another_home_or_guard_home_explicit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _use_home(home, monkeypatch)

    other_home = tmp_path / "other"
    observed = _observe_repair_contexts(monkeypatch)
    reconciliation.repair_failing_managed_harness_hooks(_Store(other_home / ".hol-guard"), home_dir=other_home)
    assert [context.home_override_explicit for context in observed] == [True]

    # A custom Guard home stays explicit, so the hooks reach the state the
    # daemon serves rather than the default Guard home.
    observed = _observe_repair_contexts(monkeypatch)
    reconciliation.repair_failing_managed_harness_hooks(_Store(tmp_path / "custom-guard"), home_dir=home)
    assert [context.home_override_explicit for context in observed] == [True]


@pytest.mark.parametrize(
    ("manifest", "explicit"),
    [
        ({"hook_workspace_explicit": False}, False),
        ({"hook_workspace_explicit": True}, True),
        # An install that recorded no choice keeps the earlier reading.
        ({}, True),
    ],
)
def test_hook_repair_names_a_folder_only_when_the_install_did(
    manifest: dict[str, object],
    explicit: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every install stores the folder its command ran in, named by the user or not.

    Codex signs that folder into the hook record only when it was named. A
    repair that always called it named was refused as another installation, so
    an update that starts a new daemon never refreshed the hooks.
    """

    home = tmp_path / "home"
    folder = tmp_path / "project"
    home.mkdir()
    folder.mkdir()
    _use_home(home, monkeypatch)
    row = {"harness": "codex", "active": True, "workspace": str(folder), "manifest": manifest}

    class _InstalledStore(_Store):
        def list_managed_installs(self) -> list[dict[str, object]]:
            return [row]

        def get_managed_install(self, harness: str) -> dict[str, object] | None:
            return row if harness == "codex" else None

    store = _InstalledStore(home / ".hol-guard")
    _observe_repair_contexts(monkeypatch)
    observed: list[HarnessContext] = []
    monkeypatch.setattr(native_install_facts, "install_facts", lambda context, _names: observed.append(context) or {})

    reconciliation.repair_failing_managed_harness_hooks(store, home_dir=home)
    reconciliation.managed_hook_repair_facts(store, "codex", str(folder), home_dir=home)

    assert [context.workspace_override_explicit for context in observed] == [explicit, explicit]
    assert {context.workspace_dir for context in observed} == {folder.resolve()}
