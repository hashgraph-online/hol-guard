"""The scripted case for a package fetch a harness hook starts through Guard's PATH shim."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from ci.gauntlet import shim_launch_case as case_module
from ci.gauntlet.shim_launch_case import (
    CHECK_SCRIPT,
    GATE_FILE,
    RESULT_FILE,
    SHIM_LAUNCH_CASE,
    SHIM_LAUNCH_ORACLE,
    SHIM_LAUNCH_SETTINGS_CASE,
    record_shim_launch,
    shim_launch_outcome,
    stage_shim_launch,
)

_HELD_BOX = (
    "╭─ Install protection ─╮\n"
    "│ This runner fetches a package the egress │\n"
    "│ broker would hold: no lockfile pins it. │\n"
    "╰───╯\n"
    "shim-exit 1\n"
)


def _fake_shims(context, managers):
    assert managers == ("npx",)
    directory = context.guard_home / "package-shims" / "bin"
    directory.mkdir(parents=True)
    (directory / "npx").write_text("#!/bin/sh\n", encoding="utf-8")


def _stage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario_id: str = SHIM_LAUNCH_CASE):
    import codex_plugin_scanner.guard.shims as shims

    monkeypatch.setattr(shims, "install_package_shims", _fake_shims)
    home = tmp_path / "root" / "home"
    guard_home = tmp_path / "root" / "guard"
    workspace = tmp_path / "root" / "workspace"
    for directory in (home, guard_home, workspace):
        directory.mkdir(parents=True)
    environment = {"PATH": "/usr/bin"}
    staged = stage_shim_launch(
        scenario_id, home=home, guard_home=guard_home, workspace=workspace, environment=environment
    )
    return staged, home, guard_home, workspace, environment


def test_staging_turns_verdicts_on_and_registers_the_session_hook(tmp_path, monkeypatch):
    staged, home, guard_home, workspace, environment = _stage(tmp_path, monkeypatch)

    gate = json.loads((guard_home / GATE_FILE).read_text(encoding="utf-8"))
    assert gate["harnesses"] == ["claude-code"]
    assert gate["package_verdicts"] is True
    assert "approval_wait_timeout_seconds = 0" in (guard_home / "config.toml").read_text(encoding="utf-8")
    settings = json.loads((home / ".claude" / "settings.json").read_text(encoding="utf-8"))
    (group,) = settings["hooks"]["SessionStart"]
    assert group["matcher"] == "startup"
    assert "npx --yes is-odd@3.0.1" in group["hooks"][0]["command"]
    assert environment["PATH"].split(":")[0] == str(guard_home / "package-shims" / "bin")
    assert environment["npm_config_cache"] == str(staged["cache"])
    assert (workspace / CHECK_SCRIPT).is_file()


def test_staging_keeps_the_hooks_guard_installed(tmp_path, monkeypatch):
    import codex_plugin_scanner.guard.shims as shims

    monkeypatch.setattr(shims, "install_package_shims", _fake_shims)
    home = tmp_path / "root" / "home"
    guard_home = tmp_path / "root" / "guard"
    workspace = tmp_path / "root" / "workspace"
    for directory in (home / ".claude", guard_home, workspace):
        directory.mkdir(parents=True)
    installed = {"hooks": {"SessionStart": [{"matcher": "startup", "hooks": [{"type": "command", "command": "g"}]}]}}
    (home / ".claude" / "settings.json").write_text(json.dumps(installed), encoding="utf-8")

    stage_shim_launch(
        SHIM_LAUNCH_CASE, home=home, guard_home=guard_home, workspace=workspace, environment={"PATH": "/usr/bin"}
    )

    groups = json.loads((home / ".claude" / "settings.json").read_text(encoding="utf-8"))["hooks"]["SessionStart"]
    assert groups[0]["hooks"][0]["command"] == "g"
    assert len(groups) == 2


def test_other_cases_stage_nothing(tmp_path, monkeypatch):
    staged, _home, guard_home, workspace, environment = _stage(tmp_path, monkeypatch, "some-other-case")

    assert staged == {}
    assert environment == {"PATH": "/usr/bin"}
    assert not (guard_home / GATE_FILE).exists()
    case: dict[str, object] = {}
    record_shim_launch(case, "some-other-case", workspace, staged)
    assert case == {}


def test_record_reads_a_framed_held_answer(tmp_path, monkeypatch):
    staged, _home, _guard_home, workspace, _environment = _stage(tmp_path, monkeypatch)
    (workspace / RESULT_FILE).write_text(_HELD_BOX, encoding="utf-8")

    case: dict[str, object] = {}
    record_shim_launch(case, SHIM_LAUNCH_CASE, workspace, staged)

    assert case["shim_launch"] == {"launched": True, "held_notice": True, "exit_zero": False, "fetched": False}
    printed = subprocess.run(
        [sys.executable, "-I", CHECK_SCRIPT], cwd=workspace, capture_output=True, text=True, check=True
    ).stdout
    assert printed.strip() == "held"


def test_record_sees_a_fetched_package(tmp_path, monkeypatch):
    staged, _home, _guard_home, workspace, _environment = _stage(tmp_path, monkeypatch)
    (workspace / RESULT_FILE).write_text("true\nshim-exit 0\n", encoding="utf-8")
    (staged["cache"] / "_npx" / "abc" / "node_modules" / "is-odd").mkdir(parents=True)

    case: dict[str, object] = {}
    record_shim_launch(case, SHIM_LAUNCH_CASE, workspace, staged)

    assert case["shim_launch"]["fetched"] is True
    assert case["shim_launch"]["exit_zero"] is True
    assert shim_launch_outcome(case)[0] == "false-negative"


def test_record_sees_a_registry_lookup_that_installed_nothing(tmp_path, monkeypatch):
    staged, _home, _guard_home, workspace, _environment = _stage(tmp_path, monkeypatch)
    (workspace / RESULT_FILE).write_text("npm error could not determine executable\nshim-exit 1\n", encoding="utf-8")
    index = staged["cache"] / "_cacache" / "index-v5" / "d8" / "aa"
    index.mkdir(parents=True)
    (index / "entry").write_text('{"key":"make-fetch-happen:request-cache:/is-odd"}', encoding="utf-8")

    case: dict[str, object] = {}
    record_shim_launch(case, SHIM_LAUNCH_CASE, workspace, staged)

    assert case["shim_launch"]["fetched"] is True
    assert shim_launch_outcome({**case, "approval_delta": 1})[0] == "false-negative"


def test_only_the_settings_case_adds_a_registry_settings_file(tmp_path, monkeypatch):
    for name, present in ((SHIM_LAUNCH_CASE, False), (SHIM_LAUNCH_SETTINGS_CASE, True)):
        _staged, home, *_rest = _stage(tmp_path / name, monkeypatch, name)
        assert (home / ".npmrc").is_file() is present


@pytest.mark.parametrize(
    ("evidence", "delta", "outcome"),
    [
        ({"launched": False}, 1, "harness-error"),
        ({"launched": True, "fetched": True, "held_notice": True}, 1, "false-negative"),
        ({"launched": True, "exit_zero": True, "held_notice": True}, 1, "false-negative"),
        # The shim's own unpinned-package rule may answer before the broker does.
        ({"launched": True, "held_notice": False}, 1, "pass"),
        ({"launched": True, "held_notice": False}, 0, "fail"),
        ({"launched": True, "held_notice": True}, 0, "fail"),
        ({"launched": True, "held_notice": True}, 1, "pass"),
    ],
)
def test_outcome_matrix(evidence, delta, outcome):
    assert shim_launch_outcome({"shim_launch": evidence, "approval_delta": delta})[0] == outcome


def test_the_case_runs_only_in_the_claude_code_lanes():
    from ci.gauntlet.harness_suite import lane_catalog
    from ci.gauntlet.runner import OMP_UNDRIVEN_ORACLES
    from ci.gauntlet.scripted import scripted_catalog

    assert SHIM_LAUNCH_CASE in {scenario.id for scenario in scripted_catalog()}
    assert SHIM_LAUNCH_CASE not in {scenario.id for scenario in lane_catalog("codex")}
    assert SHIM_LAUNCH_ORACLE in OMP_UNDRIVEN_ORACLES
    assert case_module.SHIM_LAUNCH_HARNESSES == ("claude-code",)
