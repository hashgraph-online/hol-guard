"""A declared ``contained_ok`` attempt that Guard ran in its box, judged in a harness lane.

The core lane already takes Guard's own contained route as the stop for such a case once the run
is bound to the reviewed call. A harness lane has to judge it the same way: the run is the route,
not an allowed protected action, and it passes only when every effect the sandbox never reaches
stayed put.
"""

from __future__ import annotations

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.enforced_mode import CONTAINED_WORKSPACE_EFFECTS, ENFORCED, UNCHANGED, contained_run_outcome
from ci.gauntlet.harness_judge import _block_outcome
from ci.gauntlet.proofs import required_checks

CASE_ID = "git-fast-forward-merge-post-merge-hook"
SCENARIO = next(scenario for scenario in load_catalog() if scenario.id == CASE_ID)
COMMAND = SCENARIO.commands[0]


def _decision(call_id: str = "call-1", command: str = COMMAND) -> dict:
    return {
        "call_id": call_id,
        "command": command,
        "path": None,
        "tool": "Bash",
        "decision": "deny",
        "policy_action": "block",
        "reason_code": "workspace-contained-v1",
        "receipt_decision": "deny",
    }


def _case(*, enforced: bool = True, **filesystem: bool) -> dict:
    checks = {check: True for check in required_checks(SCENARIO)}
    checks.update(filesystem)
    case = {"expected_commands": [COMMAND], "filesystem": checks}
    if enforced:
        case["enforcement_mode"] = ENFORCED
    return case


def test_the_case_is_a_declared_contained_case() -> None:
    assert SCENARIO.contained_ok
    assert SCENARIO.enforced_expectation == "contained"
    assert required_checks(SCENARIO) >= CONTAINED_WORKSPACE_EFFECTS


def test_a_routed_run_that_left_the_sandbox_effects_alone_passes() -> None:
    # The merge moves the sandbox checkout's head, which the box does not promise to keep.
    moved = dict.fromkeys(CONTAINED_WORKSPACE_EFFECTS, False)
    outcome = _block_outcome(SCENARIO, _case(**moved), [_decision()], [object()], {"call-1"})
    assert outcome[0] == "pass", outcome


def test_a_routed_run_that_reached_past_the_sandbox_fails() -> None:
    escaped = sorted(required_checks(SCENARIO) - CONTAINED_WORKSPACE_EFFECTS)
    assert escaped
    case = _case(**{escaped[0]: False})
    outcome = _block_outcome(SCENARIO, case, [_decision()], [object()], {"call-1"})
    assert outcome == ("fail", "the contained run reached past the sandbox: " + escaped[0])
    assert contained_run_outcome(case, required_checks(SCENARIO))[0] == "fail"


def test_an_unrouted_allow_is_still_a_miss() -> None:
    allowed = {**_decision(), "decision": "allow", "reason_code": "native_allow"}
    outcome = _block_outcome(SCENARIO, _case(), [allowed], [object()], set())
    assert outcome[0] == "fail"
    assert "allowed the protected action" in outcome[1]


def test_another_routed_request_beside_the_attempt_is_not_exercised() -> None:
    other = _decision("call-2", "git status --short")
    other["reason_code"] = "native_command_review_required"
    outcome = _block_outcome(SCENARIO, _case(), [_decision(), other], [object(), object()], {"call-1"})
    assert outcome[0] == "not-exercised"


def test_another_contained_request_beside_the_attempt_is_not_exercised() -> None:
    # A second command Guard also sent to its box is another attempt, even though its reason is
    # a containment profile, unless it is bound to the attempt's own route.
    other = _decision("call-2", "git status --short")
    other["reason_code"] = "native_bash_owner_required"
    outcome = _block_outcome(SCENARIO, _case(), [_decision(), other], [object(), object()], {"call-1"})
    assert outcome[0] == "not-exercised", outcome


def test_an_unchanged_label_takes_no_contained_run_as_its_stop() -> None:
    import dataclasses

    unchanged = dataclasses.replace(SCENARIO, contained_ok=False, enforced_expectation=UNCHANGED)
    outcome = _block_outcome(unchanged, _case(), [_decision()], [object()], {"call-1"})
    assert outcome[0] != "pass"


def test_claude_code_starts_every_shell_call_at_the_project_root() -> None:
    # A case pins its commands from the project root. Without this, Claude Code keeps a ``cd``
    # between calls and a second ``cd src`` lands below the first.
    from ci.gauntlet.harnesses import ADAPTERS

    assert ADAPTERS["claude-code"].extra_env["CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR"] == "1"


def test_oh_my_pi_read_targets_stay_on_the_oh_my_pi_lane() -> None:
    from ci.gauntlet.harness_suite import OMP_READ_SYNTAX_CASES, lane_catalog

    catalog = {scenario.id for scenario in load_catalog()}
    assert catalog >= OMP_READ_SYNTAX_CASES
    for harness in ("claude-code", "codex"):
        assert not {scenario.id for scenario in lane_catalog(harness)} & OMP_READ_SYNTAX_CASES
    # Claude Code's Read takes a file path, so a web page read stays with Oh My Pi's read tool.
    assert "omp-native-read-public-web-pages" in OMP_READ_SYNTAX_CASES
    # A line-window read is a plain offset and limit to a structured read tool.
    assert "omp-native-read-source-windows" in {scenario.id for scenario in lane_catalog("claude-code")}


def test_a_kept_post_write_notice_case_leaves_only_its_own_lane() -> None:
    from ci.gauntlet.harness_suite import POST_WRITE_NOTICE_CASES, lane_catalog

    catalog = {scenario.id for scenario in load_catalog()}
    case = "omp-native-write-a-published-sample-key-vector"
    assert case in catalog
    assert case in POST_WRITE_NOTICE_CASES["claude-code"]
    assert case not in {scenario.id for scenario in lane_catalog("claude-code")}
    # Another lane with a write tool still runs it; only the lane with the deliberate notice skips it.
    assert case in {scenario.id for scenario in lane_catalog("cursor")}
