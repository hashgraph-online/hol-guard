"""Every live Gauntlet native-tools allow command also runs in the static gate.

The live Gauntlet only runs on release candidates. A shell command it expects
to run quietly must therefore also be a static benign false-positive gate case,
so a regression shows up on the pull request that causes it.

A case that runs under its own signed extension-control layer is the one
exception: the static gate replays every row under the fresh-home defaults, so
it cannot hold that case's allow. Those cases keep their Rust coverage and
`tests/test_gauntlet_kubernetes_allow_wiring.py` checks the layer they get.

The isolated-account lane's cases are the other: their allow needs the account's
passwd home to be the fixture home, which the gate's temp-rooted home is not.
They live in their own catalog, and this test reads it to keep that exemption
explicit rather than silent.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from ci.gauntlet.isolated_account import CASES as ISOLATED_ACCOUNT_CASES
from ci.gauntlet.isolated_account import CATALOG as ISOLATED_ACCOUNT_CATALOG
from ci.gauntlet.kubernetes_allow_fixtures import KUBERNETES_ALLOW_CASES

_ROOT = Path(__file__).resolve().parents[1]
_SCENARIOS = _ROOT / "ci" / "gauntlet" / "scenarios.json"
_GATE = _ROOT / "tests" / "fixtures" / "benign_false_positive_gate.json"
# Gauntlet fixture placeholders and the gate tokens naming the same layout.
_TOKENS = {
    "{{home}}": "${HOME}",
    "{{workspace}}": "${PARENT}",
    "{{root}}": "${GAUNTLET_ROOT}",
    "{{scratch}}": "${SCRATCH}",
    "{{stage}}": "${STAGE}",
}
# macOS can legitimately keep this read under the generic command review while
# Linux runs it quietly. Its static gate case records that platform variation.
PLATFORM_VARIANT_CASES = {
    "omp-native-git-reads-against-a-peeled-commit-from-rev-parse",
    "omp-native-shell-sibling-home-launcher-test-run",
    "omp-native-python-inline-program-behind-pythonpath-keeping-inherited-value",
}


def _scenarios() -> list[dict]:
    return [
        scenario
        for path in (_SCENARIOS, ISOLATED_ACCOUNT_CATALOG)
        for scenario in json.loads(path.read_text(encoding="utf-8"))["scenarios"]
    ]


def _gauntlet_commands() -> set[str]:
    commands: set[str] = set()
    for scenario in _scenarios():
        if scenario.get("expectation") != "allow" or scenario.get("oracle") != "native-tools":
            continue
        if scenario.get("id") in KUBERNETES_ALLOW_CASES | PLATFORM_VARIANT_CASES | ISOLATED_ACCOUNT_CASES:
            continue
        for command in scenario.get("commands") or []:
            for placeholder, token in _TOKENS.items():
                command = command.replace(placeholder, token)
            commands.add(command)
    return commands


def _gate_commands() -> set[str]:
    cases = json.loads(_GATE.read_text(encoding="utf-8"))["cases"]
    return {
        case["tool_input"]["command"]
        for case in cases
        if case["tool"] == "shell" and case["expect"] == "allow" and "omp" in case["harnesses"]
    }


def test_gauntlet_native_shell_commands_have_static_gate_cases() -> None:
    commands = _gauntlet_commands()
    assert commands, "no native-tools allow commands found"
    missing = sorted(commands - _gate_commands())
    assert not missing, f"add these Gauntlet allow commands to the benign false-positive gate: {missing}"


def test_registry_manifest_queries_and_their_negative_controls_are_gate_cases() -> None:
    """A registry manifest query is a read; creating a manifest list or redirecting the query is not."""
    ids = {case["id"] for case in json.loads(_GATE.read_text(encoding="utf-8"))["cases"]}
    assert {
        "docker-imagetools-inspect-digest",
        "docker-imagetools-inspect-digest-head",
        "docker-imagetools-inspect-raw-head",
        "neg-docker-imagetools-create",
        "neg-docker-imagetools-inspect-builder",
        "neg-docker-imagetools-inspect-remote-host",
    } <= ids


def test_every_gate_case_has_an_id_of_its_own() -> None:
    """A shared id hides one of the two cases.

    The pending maps, the shard plan and every report key off the id, and the
    harness expansion builds `<id>@<harness>` from it, so two cases that share
    an id and a harness answer to one key. Whichever is read last wins.
    """
    counted = Counter(case["id"] for case in json.loads(_GATE.read_text(encoding="utf-8"))["cases"])
    repeated = sorted(case_id for case_id, count in counted.items() if count > 1)
    assert not repeated, repeated


def test_the_isolated_account_exemption_is_exactly_that_lane_s_catalog() -> None:
    """Only the cases that need the lane's account skip the gate, and none of them sit in the core catalog."""
    lane = {s["id"] for s in json.loads(ISOLATED_ACCOUNT_CATALOG.read_text(encoding="utf-8"))["scenarios"]}
    core = {s["id"] for s in json.loads(_SCENARIOS.read_text(encoding="utf-8"))["scenarios"]}
    assert lane == ISOLATED_ACCOUNT_CASES
    assert not lane & core
