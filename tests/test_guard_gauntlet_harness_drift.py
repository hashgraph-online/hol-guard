"""The pinned-harness drift check, run against recorded sources rather than the registry."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ci.gauntlet import harness_drift
from ci.gauntlet.harness_instrumentation import INJECTED_KEYS

# The shape of Oh My Pi 19.4's `src/eval/touch-hook/env.ts`, cut to the lines the check reads.
_TOUCH_HOOK_SOURCE = """
export const TOUCH_SYNC_ENV = "PI_TOUCH_SYNC";
export const TOUCH_SOCK_ENV = "PI_TOUCH_SOCK";
export const TOUCH_ID_ENV = "PI_TOUCH_ID";
export function touchHookEnv(hook: string, env: Readonly<Record<string, string | undefined>>) {
	const vars: Record<string, string> = {};
	if (python !== env.PYTHONPATH) vars.PYTHONPATH = python;
	if (node !== env.NODE_OPTIONS) vars.NODE_OPTIONS = node;
	if (bun !== (env.BUN_OPTIONS ?? "")) vars.BUN_OPTIONS = bun;
	return vars;
}
"""


@pytest.mark.parametrize(
    ("pinned", "latest", "lag"),
    [("19.4.9", "19.4.11", 0), ("19.4.9", "19.5.1", 1), ("19.2.0", "19.5.1", 3), ("19.5.1", "20.0.0", None)],
)
def test_minor_lag(pinned: str, latest: str, lag: int | None) -> None:
    assert harness_drift.minor_lag(pinned, latest) == lag


def test_a_prerelease_is_not_a_version_to_compare() -> None:
    with pytest.raises(ValueError):
        harness_drift.minor_lag("19.4.11-canary.1", "19.5.1")


def test_reads_the_variables_the_touch_hook_names_and_writes() -> None:
    assert harness_drift.injected_keys(_TOUCH_HOOK_SOURCE) == {
        "PI_TOUCH_SYNC",
        "PI_TOUCH_SOCK",
        "PI_TOUCH_ID",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "BUN_OPTIONS",
    }
    assert harness_drift.injected_keys(None) == frozenset()


def test_a_pin_from_before_the_touch_hook_lags_and_reports_what_it_never_saw() -> None:
    result = harness_drift.report("19.2.0", "19.5.1", None, _TOUCH_HOOK_SOURCE)
    assert result["lagging"] is True
    assert result["minor_lag"] == 3
    assert result["injected_since_pin"] == sorted(harness_drift.injected_keys(_TOUCH_HOOK_SOURCE))
    assert result["dropped_since_pin"] == []


def test_a_pin_one_minor_behind_passes_and_names_what_the_twins_leave_out() -> None:
    result = harness_drift.report("19.4.9", "19.5.1", _TOUCH_HOOK_SOURCE, _TOUCH_HOOK_SOURCE)
    assert result["lagging"] is False
    assert result["injected_since_pin"] == []
    # The twins reproduce every variable that changes how a program starts; the socket and
    # sync flags only steer the hook itself.
    assert result["not_reproduced_by_twins"] == ["PI_TOUCH_SOCK", "PI_TOUCH_SYNC"]
    assert result["reproduced_but_not_injected"] == []


def test_a_major_release_always_lags() -> None:
    assert harness_drift.report("19.5.1", "20.0.0", _TOUCH_HOOK_SOURCE, _TOUCH_HOOK_SOURCE)["lagging"] is True


def test_reads_the_pin_from_the_lane_manifest(tmp_path: Path) -> None:
    manifest = tmp_path / "ci" / "pi-exact-continuation" / "package.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps({"dependencies": {harness_drift.PACKAGE: "19.4.9"}}), encoding="utf-8")
    assert harness_drift.pinned_version(tmp_path) == "19.4.9"


def test_the_repository_pin_is_a_release_version() -> None:
    pinned = harness_drift.pinned_version(Path(__file__).resolve().parents[1])
    assert harness_drift.minor_lag(pinned, pinned) == 0


def test_main_fails_when_the_pin_lags(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = tmp_path / "ci" / "pi-exact-continuation" / "package.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps({"dependencies": {harness_drift.PACKAGE: "19.2.0"}}), encoding="utf-8")
    monkeypatch.setattr(harness_drift, "latest_version", lambda: "19.5.1")
    sources = {"19.2.0": None, "19.5.1": _TOUCH_HOOK_SOURCE}
    monkeypatch.setattr(harness_drift, "env_source", sources.get)
    assert harness_drift.main(["--root", str(tmp_path)]) == 1
    monkeypatch.setattr(harness_drift, "latest_version", lambda: "19.2.3")
    assert harness_drift.main(["--root", str(tmp_path)]) == 0


def test_the_twins_reproduce_the_program_start_variables() -> None:
    assert {"PYTHONPATH", "NODE_OPTIONS", "BUN_OPTIONS"} <= set(INJECTED_KEYS)
