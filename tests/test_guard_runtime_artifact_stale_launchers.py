"""Reconciliation rewrites hook artifacts that launch another install's Python or an older runtime."""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_harness_client, native_install_facts
from codex_plugin_scanner.guard import runtime_artifact_reconciliation as reconciliation
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.mdm import runtime_request
from tests.support.hook_launch_scan import launches_stale as _launches_stale

_FOREIGN = "/home/u/.local/pipx/venvs/hol-guard/bin/python"
_SPACED_FOREIGN = "/opt/Application Support/pipx/venvs/hol-guard/bin/python"


class _Store:
    guard_source = "test"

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


@pytest.mark.parametrize("foreign", [_FOREIGN, _SPACED_FOREIGN])
def test_the_scan_flags_a_launcher_naming_another_installs_interpreter(tmp_path: Path, foreign: str) -> None:
    store, launcher = _cline_store(tmp_path, foreign)
    assert _launches_stale("cline", store.install, store.guard_home)
    assert foreign in launcher.read_text(encoding="utf-8")


def test_the_scan_accepts_a_launcher_naming_the_current_interpreter(tmp_path: Path) -> None:
    store, _ = _cline_store(tmp_path, _current())
    assert not _launches_stale("cline", store.install, store.guard_home)


def test_a_frozen_guard_owns_no_python_launcher(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store, _ = _cline_store(tmp_path, _current())
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert _launches_stale("cline", store.install, store.guard_home)


def test_a_runtime_without_a_repair_result_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, _ = _cline_store(tmp_path, _current())
    monkeypatch.setattr(native_install_facts, "install_facts", lambda *_args: {})
    monkeypatch.setattr(native_harness_client, "ask", lambda *_args, **_fields: {})

    with pytest.raises(ValueError, match="invalid result"):
        reconciliation.repair_failing_managed_harness_hooks(store, home_dir=tmp_path / "home")


def test_a_launcher_beyond_the_path_bound_is_still_read(tmp_path: Path) -> None:
    store, launcher = _cline_store(tmp_path, _FOREIGN)
    elsewhere = []
    # The scan bounds the manifest walk to sixteen paths.
    for index in range(20):
        extra = tmp_path / f"artifact-{index}"
        extra.write_text("x", encoding="utf-8")
        elsewhere.append(str(extra))
    manifest = {**store.install["manifest"], "later": elsewhere}  # type: ignore[dict-item]

    assert launcher.is_file()
    assert _launches_stale("cline", {"manifest": manifest}, store.guard_home)


# The launcher grammar itself is covered by hook_launch_scan_tests.rs.


_OLD_DIGEST = "8" * 64
_NEW_DIGEST = "2" * 64


def _pinned(digest: str) -> str:
    return json.dumps({"hooks": [{"command": f"/g/native-runtime/{digest}/hol-guard-runtime bounded-hook-bridge"}]})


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


def test_scan_reads_a_file_only_the_install_plan_names(tmp_path: Path) -> None:
    store, setting = _zcode_store(tmp_path)
    assert not _launches_stale("zcode", store.install, store.guard_home, digest=_NEW_DIGEST)
    assert _launches_stale("zcode", store.install, store.guard_home, (setting,), digest=_NEW_DIGEST)
    setting.write_text(_pinned(_NEW_DIGEST), encoding="utf-8")
    assert not _launches_stale("zcode", store.install, store.guard_home, (setting,), digest=_NEW_DIGEST)


def test_an_adapter_that_writes_without_a_plan_is_read_through_its_manifest(tmp_path: Path) -> None:
    context = HarnessContext(home_dir=tmp_path / "home", workspace_dir=None, guard_home=tmp_path / "guard")

    assert _planned_artifact_paths("cline", context) == ()
    assert _planned_artifact_paths("no-such-harness", context) == ()


def _planned_artifact_paths(harness: str, context: HarnessContext) -> tuple[Path, ...]:
    answer = native_harness_client.ask(
        "repair_artifact_paths",
        context,
        harness=harness,
        **native_install_facts.install_plan_facts(context, (harness,)),
    )
    return tuple(Path(path) for path in answer["paths"])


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

    planned = _planned_artifact_paths

    assert not _launches_stale("zcode", install, context.guard_home, planned("zcode", context))

    setting = cli_root / "setting.json"
    foreign = setting.read_text(encoding="utf-8").replace(_current(), _FOREIGN)
    setting.write_text(foreign, encoding="utf-8")

    assert _FOREIGN in foreign
    paths = planned("zcode", context)
    assert setting.resolve() in paths
    assert setting.read_text(encoding="utf-8") == foreign
    assert _launches_stale("zcode", install, context.guard_home, paths)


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
