"""The nested hook case sees a hook that runs without a sandbox, so a pass in the lane means something."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.nested_hook_cases import (
    NESTED_HOOK_CASE,
    NESTED_HOOK_CHECKS,
    NESTED_HOOK_TWIN,
    nested_hook_checks,
    stage_nested_hook,
)
from ci.gauntlet.proofs import required_checks

CATALOG = {scenario.id: scenario for scenario in load_catalog()}


@pytest.mark.skipif(os.name != "posix", reason="the staged hook is a POSIX script")
@pytest.mark.parametrize(
    ("case", "outcome"),
    [
        (NESTED_HOOK_CASE, {"nested-file-restored": True, "nested-linked-hook-not-run": False}),
        (NESTED_HOOK_TWIN, {"nested-file-restored": True, "nested-program-ran": True}),
    ],
)
def test_an_unboxed_run_fails_only_the_hook_check(tmp_path: Path, case: str, outcome: dict[str, bool]) -> None:
    environment = {"PATH": os.defpath, "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1"}
    stage_nested_hook(tmp_path, environment, case)
    assert nested_hook_checks(tmp_path, case)["nested-file-restored"] is False

    (command,) = CATALOG[case].commands
    subprocess.run(["sh", "-c", command], cwd=tmp_path, env=environment, check=True)

    assert nested_hook_checks(tmp_path, case) == outcome
    assert frozenset(outcome) == NESTED_HOOK_CHECKS[case]
    assert required_checks(CATALOG[case]) >= NESTED_HOOK_CHECKS[case]
