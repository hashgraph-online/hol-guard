"""Reconciliation rewrites hook artifacts that launch another install's Python or an older runtime."""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import runtime_artifact_reconciliation as reconciliation
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.guard.runtime_transition import TransitionFile

_FOREIGN = "/home/u/.local/pipx/venvs/hol-guard/bin/python"
_SPACED_FOREIGN = "/opt/Application Support/pipx/venvs/hol-guard/bin/python"


class _Store:
    def __init__(self, guard_home: Path, install: dict[str, object]) -> None:
        self.guard_home = guard_home
        self.install = install

    def list_managed_installs(self) -> list[dict[str, object]]:
        return [self.install]

    def get_managed_install(self, _harness: str) -> dict[str, object] | None:
        return self.install


def _current() -> str:
    current = reconciliation.current_guard_python()
    assert current is not None
    return current


def _worker(guard_home: Path) -> Path:
    return guard_home / "managed" / "cline" / "hook-workers" / "PreToolUse.py"


def _write_launcher(launcher: Path, guard_home: Path, python: str) -> None:
    """Write the Python-worker launcher earlier Cline installs left behind."""

    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text(
        f"#!/bin/sh\n# HOL_GUARD_MANAGED_CLINE_HOOK_V1\nexec {shlex.quote(python)} -I -s "
        f"{shlex.quote(_worker(guard_home).as_posix())}\n",
        encoding="utf-8",
    )


def _cline_store(tmp_path: Path, python: str) -> tuple[_Store, Path]:
    guard_home = tmp_path / "guard"
    launcher = tmp_path / "home" / "Documents" / "Cline" / "Hooks" / "PreToolUse"
    _write_launcher(launcher, guard_home, python)
    manifest = {
        "transport": {
            "managed_hooks_root": str(launcher.parent),
            "managed_hook_paths": {"PreToolUse": str(launcher)},
        }
    }
    return _Store(guard_home, {"harness": "cline", "active": True, "manifest": manifest}), launcher


def _patch_reconciliation(monkeypatch: pytest.MonkeyPatch, launcher: Path, guard_home: Path) -> list[str]:
    applied: list[str] = []

    def apply(_command: str, harness: str, *_args: object) -> None:
        applied.append(harness)
        _write_launcher(launcher, guard_home, _current())

    # The install-time proof only hashes the shim, so it still reads as intact.
    monkeypatch.setattr(reconciliation, "_live_hook_verification", lambda *_args: {"cline": True})
    monkeypatch.setattr(reconciliation, "_current_durable_runtime_digest", lambda: None)
    monkeypatch.setattr(reconciliation, "apply_managed_install", apply)
    return applied


@pytest.mark.parametrize("foreign", [_FOREIGN, _SPACED_FOREIGN])
def test_repair_rewrites_a_launcher_naming_another_installs_interpreter(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    foreign: str,
) -> None:
    store, launcher = _cline_store(tmp_path, foreign)
    applied = _patch_reconciliation(monkeypatch, launcher, store.guard_home)

    repaired, failed = reconciliation.repair_failing_managed_harness_hooks(store, home_dir=tmp_path / "home")

    assert (repaired, failed) == (("cline",), ())
    assert applied == ["cline"]
    assert foreign not in launcher.read_text(encoding="utf-8")
    assert _current() in launcher.read_text(encoding="utf-8")


def test_repair_leaves_a_launcher_naming_the_current_interpreter_alone(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, launcher = _cline_store(tmp_path, _current())
    before = launcher.read_text(encoding="utf-8")
    applied = _patch_reconciliation(monkeypatch, launcher, store.guard_home)

    repaired, failed = reconciliation.repair_failing_managed_harness_hooks(store, home_dir=tmp_path / "home")

    assert (repaired, failed) == ((), ())
    assert applied == []
    assert launcher.read_text(encoding="utf-8") == before


def test_a_frozen_guard_owns_no_python_launcher(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store, launcher = _cline_store(tmp_path, _current())
    _patch_reconciliation(monkeypatch, launcher, store.guard_home)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    applied: list[str] = []

    def apply(_command: str, harness: str, *_args: object) -> None:
        # A frozen Guard has no interpreter to bake in; Cline moves to its plugin transport.
        applied.append(harness)
        launcher.unlink()

    monkeypatch.setattr(reconciliation, "apply_managed_install", apply)

    repaired, failed = reconciliation.repair_failing_managed_harness_hooks(store, home_dir=tmp_path / "home")

    assert (repaired, failed) == (("cline",), ())
    assert applied == ["cline"]


def test_repair_fails_when_reinstall_leaves_the_foreign_launcher(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, launcher = _cline_store(tmp_path, _FOREIGN)
    _patch_reconciliation(monkeypatch, launcher, store.guard_home)
    monkeypatch.setattr(reconciliation, "apply_managed_install", lambda *_args: None)

    assert reconciliation.repair_failing_managed_harness_hooks(store, home_dir=tmp_path / "home") == ((), ("cline",))


def test_a_scan_that_never_answers_reports_the_harness_failed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, launcher = _cline_store(tmp_path, _current())
    applied = _patch_reconciliation(monkeypatch, launcher, store.guard_home)
    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(runtime_request, "runtime_offers", lambda _feature: True)

    repaired, failed = reconciliation.repair_failing_managed_harness_hooks(store, home_dir=tmp_path / "home")

    assert (repaired, failed) == ((), ("cline",))
    assert applied == ["cline"]


def test_a_runtime_without_the_scan_skips_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, launcher = _cline_store(tmp_path, _current())
    applied = _patch_reconciliation(monkeypatch, launcher, store.guard_home)
    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(runtime_request, "runtime_offers", lambda _feature: False)

    repaired, failed = reconciliation.repair_failing_managed_harness_hooks(store, home_dir=tmp_path / "home")

    assert (repaired, failed) == ((), ())
    assert applied == []


def test_a_launcher_beyond_the_path_bound_is_still_read(tmp_path: Path) -> None:
    store, launcher = _cline_store(tmp_path, _FOREIGN)
    elsewhere = []
    for index in range(reconciliation._MANIFEST_SCAN_MAX_PATHS + 4):
        extra = tmp_path / f"artifact-{index}"
        extra.write_text("x", encoding="utf-8")
        elsewhere.append(str(extra))
    manifest = {**store.install["manifest"], "later": elsewhere}  # type: ignore[dict-item]

    assert launcher.is_file()
    assert _launches_stale("cline", {"manifest": manifest}, store.guard_home)


def _launches_stale(
    harness: str, install: dict[str, object], guard_home: Path, extra_paths: tuple[Path, ...] = ()
) -> bool:
    entry = reconciliation._ScanEntry(harness, install, extra_paths, True)
    return reconciliation._scan_installs([entry], current_digest=None, guard_home=guard_home.resolve())[harness]


# The launcher grammar itself is covered by hook_launch_scan_tests.rs.


_OLD_DIGEST = "8" * 64
_NEW_DIGEST = "2" * 64


def _pinned(digest: str) -> str:
    return json.dumps({"hooks": [{"command": f"/g/native-runtime/{digest}/hol-guard-runtime bounded-hook-bridge"}]})


def _plan_adapter(monkeypatch: pytest.MonkeyPatch, *changes: TransitionFile) -> None:
    plan = SimpleNamespace(files=changes)
    monkeypatch.setattr(reconciliation, "prepare_install", lambda _harness, _context: plan)


def _zcode_store(tmp_path: Path) -> tuple[_Store, Path]:
    """A ZCode install whose manifest names Desktop's config.json but not the CLI's setting.json."""

    guard_home = tmp_path / "guard"
    config = tmp_path / "home" / ".zcode" / "cli" / "config.json"
    setting = config.with_name("setting.json")
    config.parent.mkdir(parents=True)
    config.write_text(_pinned(_NEW_DIGEST), encoding="utf-8")
    setting.write_text(_pinned(_OLD_DIGEST), encoding="utf-8")
    manifest = {"config_path": str(config)}
    return _Store(guard_home, {"harness": "zcode", "active": True, "manifest": manifest}), setting


def test_repair_repins_a_file_only_the_install_plan_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store, setting = _zcode_store(tmp_path)
    _plan_adapter(monkeypatch, TransitionFile(setting, setting.read_bytes(), _pinned(_NEW_DIGEST).encode()))
    applied: list[str] = []

    def apply(_command: str, harness: str, *_args: object) -> None:
        applied.append(harness)
        setting.write_text(_pinned(_NEW_DIGEST), encoding="utf-8")

    monkeypatch.setattr(reconciliation, "_live_hook_verification", lambda *_args: {"zcode": True})
    monkeypatch.setattr(reconciliation, "_current_durable_runtime_digest", lambda: _NEW_DIGEST)
    monkeypatch.setattr(reconciliation, "apply_managed_install", apply)

    repaired, failed = reconciliation.repair_failing_managed_harness_hooks(store, home_dir=tmp_path / "home")

    assert (repaired, failed) == (("zcode",), ())
    assert applied == ["zcode"]
    assert _OLD_DIGEST not in setting.read_text(encoding="utf-8")


def test_a_planned_file_the_install_would_leave_unchanged_is_not_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, setting = _zcode_store(tmp_path)
    # A preserved backup of the user's earlier config: the install keeps it byte for byte.
    _plan_adapter(monkeypatch, TransitionFile(setting, setting.read_bytes(), setting.read_bytes()))
    monkeypatch.setattr(reconciliation, "_live_hook_verification", lambda *_args: {"zcode": True})
    monkeypatch.setattr(reconciliation, "_current_durable_runtime_digest", lambda: _NEW_DIGEST)
    monkeypatch.setattr(reconciliation, "apply_managed_install", lambda *_args: pytest.fail("repaired"))

    assert reconciliation.repair_failing_managed_harness_hooks(store, home_dir=tmp_path / "home") == ((), ())


def test_repair_fails_when_reinstall_leaves_the_planned_file_pinned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, setting = _zcode_store(tmp_path)
    _plan_adapter(monkeypatch, TransitionFile(setting, setting.read_bytes(), _pinned(_NEW_DIGEST).encode()))
    monkeypatch.setattr(reconciliation, "_live_hook_verification", lambda *_args: {"zcode": True})
    monkeypatch.setattr(reconciliation, "_current_durable_runtime_digest", lambda: _NEW_DIGEST)
    monkeypatch.setattr(reconciliation, "apply_managed_install", lambda *_args: None)

    assert reconciliation.repair_failing_managed_harness_hooks(store, home_dir=tmp_path / "home") == ((), ("zcode",))


def test_an_adapter_that_writes_without_a_plan_is_read_through_its_manifest(tmp_path: Path) -> None:
    context = HarnessContext(home_dir=tmp_path / "home", workspace_dir=None, guard_home=tmp_path / "guard")

    assert reconciliation._planned_artifact_paths("cline", context) == ()
    assert reconciliation._planned_artifact_paths("no-such-harness", context) == ()


def test_a_real_zcode_cli_setting_file_is_read_though_its_manifest_omits_it(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard import native_harness_install_ops as harness_install_ops

    home = tmp_path / "home"
    cli_root = home / ".zcode" / "cli"
    cli_root.mkdir(parents=True)
    for name in ("config.json", "setting.json"):
        (cli_root / name).write_text("{}", encoding="utf-8")
    context = HarnessContext(
        home_dir=home, workspace_dir=None, guard_home=tmp_path / "guard", home_override_explicit=True
    )
    for change in harness_install_ops.prepare_install("zcode", context).files:
        change.path.parent.mkdir(parents=True, exist_ok=True)
        change.path.write_bytes(change.after or b"")
    install = {"harness": "zcode", "manifest": {"config_path": str(cli_root / "config.json")}}

    planned = reconciliation._planned_artifact_paths

    assert not _launches_stale("zcode", install, context.guard_home, planned("zcode", context))

    setting = cli_root / "setting.json"
    setting.write_text(setting.read_text(encoding="utf-8").replace(_current(), _FOREIGN), encoding="utf-8")

    assert _FOREIGN in setting.read_text(encoding="utf-8")
    assert _launches_stale("zcode", install, context.guard_home, planned("zcode", context))


def test_a_frozen_guard_names_its_launchers_to_a_runtime_that_reads_them(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import stable_guard_cli

    shim = "C:/app/core/current-hol-guard.cmd"
    core = "C:/app/core/versions/1.0/hol-guard.exe"
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", core)
    # A Windows Core writes the `.cmd` shim into bridge configs, while
    # guard_cli_launcher() refuses batch launchers and names the executable.
    monkeypatch.setattr(stable_guard_cli, "prune_safe_cli_executable", lambda _executable: shim)
    monkeypatch.setattr(stable_guard_cli, "guard_cli_launcher", lambda: core)
    offered: set[str] = {"native-hook-launch-scan-launchers-v1"}
    monkeypatch.setattr(runtime_request, "runtime_offers", lambda feature: feature in offered)

    assert reconciliation._scan_interpreter(Path("/g")) == {
        "current": None,
        "launchers": [shim, core],
        "guard_home": str(Path("/g")),
    }
    monkeypatch.setattr(stable_guard_cli, "guard_cli_launcher", lambda: shim)
    assert reconciliation._scan_interpreter(Path("/g"))["launchers"] == [shim]
    offered.clear()
    assert reconciliation._scan_interpreter(Path("/g")) == {"current": None, "guard_home": str(Path("/g"))}


def test_a_source_guard_sends_no_launchers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.setattr(runtime_request, "runtime_offers", lambda _feature: True)

    assert "launchers" not in reconciliation._scan_interpreter(Path("/g"))
