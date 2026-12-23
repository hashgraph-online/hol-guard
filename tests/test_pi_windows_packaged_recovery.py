"""Exercise the rendered Pi recovery code with a packaged Windows runtime."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.cli.update_commands import _repair_pi_family_install
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.native_daemon_manage import retire_all_guard_daemons_for_home
from codex_plugin_scanner.guard.store import GuardStore
from tests.pi_extension_support import managed_extension_source
from tests.pi_managed_extension_client import enable_managed_extension

pytestmark = pytest.mark.skipif(
    os.name != "nt" or os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1",
    reason="requires the installed Windows recovery lane",
)

_RUN_RECOVERY = """
const childProcess = (await import('node:child_process')).default;
const { syncBuiltinESMExports } = await import('node:module');
const originalSpawn = childProcess.spawn;
const spawns = [];
childProcess.spawn = (command, args, options) => {
  const pathEntries = Object.entries(options?.env ?? process.env).filter(([key]) => key.toUpperCase() === 'PATH');
  spawns.push({
    native: args[0] === 'daemon-manage', isolated: options?.env !== undefined, pathEntries, cwd: options?.cwd,
  });
  return originalSpawn(command, args, options);
};
syncBuiltinESMExports();
const runOriginal = runGuardCliCommand;
const calls = [];
runGuardCliCommand = async (command, args, body, timeout, recoveryDllPath) => {
  const isNative = args[0] === 'daemon-manage';
  const result = isNative && process.argv.includes('--expire-probe')
    ? await runOriginal(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], '', 100, recoveryDllPath)
    : isNative && process.argv.includes('--dll-missing')
      ? { status: -1073741515, stdout: '', stderr: '' }
      : await runOriginal(command, args, body, timeout, recoveryDllPath);
  calls.push({
    isNative, timeout, status: result.status, errorCode: guardCliProcessErrorCode(result.error),
    outcome: isNative && result.status === 0 ? JSON.parse(result.stdout).outcome : null,
  });
  if (result.error || result.status !== 0) console.error(result.error, result.stderr);
  return result;
};
const recovered = await recoverGuardDaemon(GUARD_DAEMON_READINESS_TIMEOUT_MS, 'transport-failure');
console.log(JSON.stringify({ recovered, calls, spawns, budget: GUARD_DAEMON_READINESS_TIMEOUT_MS }));
"""
_BINDING_PREFIX = "const GUARD_NATIVE_LIVE_RECOVERY = "
_RECOVERY_ARGS_PREFIX = "const GUARD_DAEMON_RECOVERY_ARGS = "


def _json_field(source: str, prefix: str) -> tuple[str, object]:
    line = next(line for line in source.splitlines() if line.startswith(prefix))
    return line, json.loads(line.removeprefix(prefix).removesuffix(";"))


def _replace_json_field(source: str, prefix: str, line: str, data: object) -> str:
    return source.replace(line, f"{prefix}{json.dumps(data)};", 1)


def _extension(home: Path, guard_home: Path, harness: str) -> str:
    source = managed_extension_source(
        guard_home=guard_home,
        home_dir=home,
        settings_path=home / "settings.json",
        harness=harness,
    )
    assert "const GUARD_NATIVE_LIVE_RECOVERY =" in source
    return source


def _attempt(source: str, fixture: Path, *options: str) -> tuple[dict[str, object], str]:
    fixture.write_text(source + "\n" + _RUN_RECOVERY, encoding="utf-8")
    node = shutil.which("node")
    assert node is not None
    ambient_path = str(fixture.parent / "ambient-path-fixture")
    environment = {key: value for key, value in os.environ.items() if key.upper() != "PATH"}
    environment["Path"] = ambient_path
    result = subprocess.run(
        [node, "--experimental-strip-types", str(fixture), *options],
        env=environment,
        capture_output=True,
        text=True,
        timeout=35,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    outcome = json.loads(result.stdout)
    _, binding = _json_field(source, _BINDING_PREFIX)
    for spawn in outcome["spawns"]:
        if spawn["native"] or spawn["isolated"]:
            assert spawn["pathEntries"] == [["PATH", binding["dll_path"]]]
        else:
            assert [value for _, value in spawn["pathEntries"]] == [ambient_path]
        if spawn["native"]:
            assert Path(spawn["cwd"]) == Path(binding["command"]).parent
    return outcome, result.stderr


def _recover(tmp_path: Path, home: Path, guard_home: Path, harness: str) -> tuple[dict[str, object], dict[str, object]]:
    outcome, stderr = _attempt(_extension(home, guard_home, harness), tmp_path / f"{harness}-recovery.mts")
    assert outcome["recovered"] is True, (outcome, stderr)
    return outcome, json.loads((guard_home / "daemon-state.json").read_text(encoding="utf-8"))


def test_packaged_windows_pi_recovery_refuses_a_changed_executable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _extension(tmp_path, tmp_path / "guard-home", "pi")
    binding_line, binding = _json_field(source, _BINDING_PREFIX)
    assert binding["bundled"] is True
    runtime = Path(binding["command"])
    package = runtime.parent.parent
    new_root = tmp_path / "copied-wheel"
    shutil.copytree(package, new_root / package.name)
    replacement = new_root / runtime.relative_to(package.parent)
    with replacement.open("r+b") as binary:
        binary.seek(-1, os.SEEK_END)
        last_byte = binary.read(1)
        binary.seek(-1, os.SEEK_END)
        binary.write(bytes([last_byte[0] ^ 1]))
    assert replacement.stat().st_size == binding["size"]
    binding["command"] = str(replacement)
    binding["package_version"] = "0.0.0"
    checked = _replace_json_field(source, _BINDING_PREFIX, binding_line, binding)
    args_line, args = _json_field(checked, _RECOVERY_ARGS_PREFIX)
    old_root = str(package.parent).replace("\\", "\\\\")
    assert old_root in args[-1]
    audit = tmp_path / "native-spawns.txt"
    bootstrap = args[-1].replace(old_root, str(new_root).replace("\\", "\\\\"), 1)
    args[-1] = (
        "import sys;sys.addaudithook(lambda event,args: "
        f"open({str(audit)!r},'a',encoding='utf-8').write(str(args[0])+chr(10)) "
        "if event=='subprocess.Popen' else None);" + bootstrap
    )
    checked = _replace_json_field(checked, _RECOVERY_ARGS_PREFIX, args_line, args)
    monkeypatch.setenv("HOL_GUARD_NATIVE", "force")
    monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", sys.executable)

    outcome, stderr = _attempt(checked, tmp_path / "changed-recovery.mts")
    assert outcome["recovered"] is False, (outcome, stderr)
    (bootstrap,) = outcome["calls"]
    assert bootstrap["isNative"] is False and bootstrap["status"] != 0
    assert "Guard could not verify the installed bundled runtime" in stderr
    assert not audit.exists()


@pytest.mark.parametrize(("harness", "display_name"), [("pi", "Pi"), ("omp", "Oh My Pi")])
def test_packaged_windows_update_refreshes_the_pinned_runtime(tmp_path: Path, harness: str, display_name: str) -> None:
    guard_home = tmp_path / ".hol-guard"
    context = HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=guard_home)
    store = GuardStore(guard_home, prime_policy_integrity=False)
    agent_root = tmp_path / f".{harness}" / "agent"
    extension = agent_root / "extensions" / "hol-guard.ts"
    settings = agent_root / "settings.json"
    extension.parent.mkdir(parents=True)
    source = managed_extension_source(guard_home=guard_home, home_dir=tmp_path, settings_path=settings, harness=harness)
    binding_line, binding = _json_field(source, _BINDING_PREFIX)
    old_digest = "1" * 64 if binding["sha256"] == "0" * 64 else "0" * 64
    stale_binding = binding_line.replace(binding["sha256"], old_digest)
    extension.write_text(source.replace(binding_line, stale_binding, 1), encoding="utf-8")
    enable_managed_extension(settings_path=settings, extension_path=extension)
    now = "2026-12-11T00:00:00+00:00"
    store.set_managed_install(harness, True, None, {"config_path": str(extension)}, now)

    repaired, warning = _repair_pi_family_install(
        harness=harness, display_name=display_name, context=context, store=store, workspace=None, now=now
    )
    assert warning is None
    assert repaired is not None
    assert extension.read_text(encoding="utf-8") == source


def test_packaged_windows_pi_recovery_starts_and_then_retains_the_daemon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import codex_plugin_scanner

    assert (
        Path(codex_plugin_scanner.__file__)
        .resolve()
        .is_relative_to(Path(os.environ["HOL_GUARD_PI_TEST_WHEEL_ROOT"]).resolve())
    )
    home = tmp_path / "user"
    home.mkdir()
    guard_home = home / ".hol-guard"
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard_home))
    monkeypatch.setenv("GUARD_DAEMON_IDLE_TIMEOUT_SECONDS", "300")
    GuardStore(guard_home, prime_policy_integrity=False)
    try:
        started, first_state = _recover(tmp_path, home, guard_home, "omp")
        first, launch = started["calls"]
        assert first["isNative"] is True and first["outcome"] == "legacy_recovery_required"
        assert launch["isNative"] is False and launch["status"] == 0
        assert 0 < first["timeout"] <= started["budget"] // 2
        assert 0 < launch["timeout"] < started["budget"]

        retained, second_state = _recover(tmp_path, home, guard_home, "pi")
        (live,) = retained["calls"]
        assert live["isNative"] is True and live["outcome"] == "retained"
        assert (second_state["pid"], second_state["state_id"]) == (first_state["pid"], first_state["state_id"])

        for reason in ("--expire-probe", "--dll-missing"):
            recovered, stderr = _attempt(
                _extension(home, guard_home, "pi"), tmp_path / f"{reason}-recovery.mts", reason
            )
            assert recovered["recovered"] is True, (recovered, stderr)
            probe, legacy = recovered["calls"]
            assert probe["isNative"] is True
            if reason == "--expire-probe":
                assert probe["errorCode"] == "ETIMEDOUT"
            else:
                assert probe["status"] == -1073741515
            assert legacy["isNative"] is False and legacy["status"] == 0 and 0 < legacy["timeout"] < recovered["budget"]

        loaded = _extension(home, guard_home, "pi")
        binding_line, binding = _json_field(loaded, _BINDING_PREFIX)
        assert binding["bundled"] is True
        binding["sha256"] = "0" * 64
        binding["package_version"] = "0.0.0"
        loaded = _replace_json_field(loaded, _BINDING_PREFIX, binding_line, binding)
        monkeypatch.setenv("HOL_GUARD_NATIVE", "force")
        monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", sys.executable)
        refreshed, stderr = _attempt(loaded, tmp_path / "loaded-before-upgrade.mts")
        assert refreshed["recovered"] is True, (refreshed, stderr)
        (bundle_bootstrap,) = refreshed["calls"]
        assert bundle_bootstrap["isNative"] is False and bundle_bootstrap["status"] == 0
        refreshed_state = json.loads((guard_home / "daemon-state.json").read_text(encoding="utf-8"))
        assert (refreshed_state["pid"], refreshed_state["state_id"]) == (first_state["pid"], first_state["state_id"])
    finally:
        monkeypatch.delenv("HOL_GUARD_NATIVE_BINARY", raising=False)
        monkeypatch.setenv("HOL_GUARD_NATIVE", "auto")
        retire_all_guard_daemons_for_home(guard_home)
