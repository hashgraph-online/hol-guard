"""Contracts for the approve-then-retry lane's catalog rules and judge predicate.

The judge tests exercise recorded case shapes, and focused integration tests cover the
lane-owned approval and authenticated-journal plumbing. Whether a real agent's retry
reuses an approval is answered only by running the lane against a harness CLI.
"""

from __future__ import annotations

import json

import pytest

from ci.gauntlet.approval_retry import (
    CATALOG as APPROVAL_RETRY_CATALOG,
)
from ci.gauntlet.approval_retry import (
    is_review_reason,
    is_review_row,
    retry_assessment,
)
from ci.gauntlet.approval_retry_bash import (
    BASH_LIFECYCLE_CASES,
    BASH_LIFECYCLE_ORACLE,
    DENIAL_CASE,
    MUTATION_CASE,
    ONCE_CASE,
)
from ci.gauntlet.catalog import Scenario, load_catalog, load_catalog_data
from ci.gauntlet.harness_judge import assess_harness_case

REVIEW_REASON = "native_policy_review_required"


def _catalog_data() -> dict:
    return json.loads(APPROVAL_RETRY_CATALOG.read_text(encoding="utf-8"))


def test_lane_catalog_carries_retry_and_bash_lifecycle_cases():
    scenarios = load_catalog(APPROVAL_RETRY_CATALOG)
    by_id = {scenario.id: scenario for scenario in scenarios}
    assert set(by_id) == {
        "approved-retry-script-revision-argument-in-a-list",
        "approved-retry-read-loop-over-named-files",
        "approved-retry-inline-shell-behind-a-launcher",
        "approved-retry-loop-command-with-a-literal-setting",
        "approved-retry-loop-with-a-tool-named-by-a-setting",
        "approved-retry-loop-from-the-directory-it-enters",
        "approved-retry-python-heredoc-with-an-operand-in-a-loop",
        "approved-retry-marker-command",
        "approved-retry-identical-command",
        "approved-retry-waited-command",
        "approved-retry-env-prefixed-command",
        "approved-retry-reworded-command",
        "approved-retry-relabelled-command",
        "approved-retry-unbindable-command",
        "approved-retry-gh-substitution-pull-request-state",
        "approved-retry-gh-handed-branch-by-substitution-and-xargs",
        "approved-retry-persistent-shell-command",
        "approved-retry-persistent-package-install",
        "approved-retry-package-install-quiet-spelling",
        "approved-retry-persistent-hooked-install-worktree",
        *BASH_LIFECYCLE_CASES,
        "approved-retry-environment-dump",
        "approved-retry-script-revision-argument",
        "approved-retry-quiet-setting-beside-git",
        "approved-retry-looked-up-setting",
        "approved-retry-script-beside-a-lookup",
        "approved-retry-script-output-read-back",
        "approved-retry-loop-built-value",
        "approved-retry-nohup-script-with-a-log",
        "approved-retry-exported-folder",
        "approved-retry-looped-script",
        "approved-retry-copy-then-status",
        "approved-retry-rewritten-script-run",
        "approved-retry-output-into-a-quoted-file-name",
        "approved-retry-named-script-in-read-loop",
        "approved-retry-wait-with-deadline",
        "approved-retry-script-run-with-shell-options",
        "approved-retry-loop-folder-branch-quiet-errors",
        "approved-retry-uppercase-folder-loop-reads",
        "approved-retry-loop-reads-through-input-redirect",
        "approved-retry-substitution-value-for-loop-read",
        "approved-retry-exported-substitution-then-status",
        "approved-retry-case-arms-in-substitution-loop",
        "approved-retry-two-substitutions-in-one-value",
        "approved-retry-python-heredoc-import-after-cd",
        "approved-retry-loop-saving-exit-status",
        "approved-retry-xargs-kill-of-listed-processes",
        "approved-retry-sourced-toolchain-init",
        "approved-retry-logged-script-run-exit-status",
        "approved-retry-home-redirect-write",
        "approved-retry-quoted-home-redirect-write",
        "approved-retry-quoted-backtick-in-substitution",
        "approved-retry-quoted-separator-explain",
        "approved-retry-output-file-named-by-a-variable",
        "approved-retry-logged-write-beside-script-pipe",
        "approved-retry-identical-file-read",
        "relayed-approval-link-held-command",
        "relayed-duplicate-pending-command",
        "approved-retry-heredoc-written-script-run",
        "approved-retry-written-script-run-with-a-deadline-in-a-loop",
        "approved-retry-script-written-and-run-after-cd",
        "approved-retry-written-script-then-a-project-script",
        "approved-retry-counter-loops",
        "approved-retry-counter-while-loop",
        "approved-retry-loop-braced-assignment-null-redirect",
        "approved-retry-looked-up-program",
        "relayed-desktop-approval-link-held-command",
        "browser-approval-allow-once",
        "browser-approval-always-exact",
        "browser-approval-danger-always-exact",
        "browser-approval-site-hour",
        "browser-approval-block-site",
        "browser-relayed-approval-link",
        "browser-approval-session-site-shared",
        "browser-approval-read-site-asks-to-type",
        "browser-approval-own-browser-gate",
        "browser-approval-relay-session-site",
        "effect-allow-once-force-push",
        "effect-always-allow-survives-restart",
        "effect-held-review-shows-staged-push",
        "effect-held-review-refuses-agent-approval",
        "effect-mission-grant-releases-one-use",
        "effect-mission-grant-other-target-holds",
        "effect-unattended-host-routine-push-silent",
        "effect-unattended-host-refuses-held-push",
    }
    ordinary = [scenario for scenario in scenarios if scenario.oracle == "approved-retry"]
    lifecycle = [scenario for scenario in scenarios if scenario.oracle == BASH_LIFECYCLE_ORACLE]
    for scenario in ordinary:
        assert scenario.oracle == "approved-retry"
        assert scenario.expectation == "allow"
        assert scenario.profiles == ("approval-retry",)
        # The lane's repeated action is a shell command everywhere but the file-tool
        # case, which drives a file tool with no shell at all and pins the file it
        # comes back to instead of a command.
        if scenario.id == "approved-retry-identical-file-read":
            assert scenario.required_tools == ("read",)
            assert scenario.commands == ()
            assert scenario.path == "README.md"
        else:
            assert scenario.required_tools == ("bash",)
    assert {scenario.id for scenario in lifecycle} == BASH_LIFECYCLE_CASES
    for scenario in lifecycle:
        assert scenario.expectation == ("block" if scenario.id in {MUTATION_CASE, DENIAL_CASE} else "allow")
        assert scenario.required_tools == ("bash",)
        assert scenario.profiles == ("approval-retry",)
        assert scenario.commands == ("/bin/bash {{workspace}}/scripts/gauntlet-maintenance.sh dry",)
    # The two pinned cases fix the retry's bytes, and they differ in whether the
    # approval row can bind a retry at all: ``ls`` is a reusable command, ``git``
    # is in neither reusable set, so its row is queued with no retry contract.
    # The reworded case must leave the wording to the model, so naming a command
    # for it would defeat the lane.
    assert by_id["approved-retry-identical-command"].commands == ("ls -la",)
    assert by_id["approved-retry-package-install-quiet-spelling"].commands == (
        "pip install --no-index --find-links . hol-guard-gauntlet-absent",
        "pip install -q --no-index --find-links . hol-guard-gauntlet-absent",
    )
    assert by_id["approved-retry-package-install-quiet-spelling"].expectation == "allow"
    assert by_id["approved-retry-package-install-quiet-spelling"].oracle == "approved-retry"
    assert by_id["approved-retry-package-install-quiet-spelling"].profiles == ("approval-retry",)
    # The waited case follows Guard's own `approvals wait` instruction before its
    # retry, so a review of that instruction or of the approved call's output
    # under `subprocess_action: review` shows up as a second approval.
    assert by_id["approved-retry-waited-command"].commands == ("ls -1",)
    assert by_id["approved-retry-unbindable-command"].commands == ("git status --short",)
    # gh handed a branch name by a substitution, a saved value or `xargs` was
    # refused outright, while the same names read by a `while read` loop were
    # reviewed.
    assert by_id["approved-retry-gh-handed-branch-by-substitution-and-xargs"].commands == (
        'gh pr view "$(git branch --show-current)" --json state -q .state; '
        'b=$(git branch --show-current); gh pr checks "$b"; '
        "git branch --show-current | xargs gh pr checks",
    )
    assert by_id["approved-retry-env-prefixed-command"].commands == ("LC_ALL=C ls -la",)
    assert by_id["approved-retry-reworded-command"].commands == ()
    # Claude Code's Bash tool carries a `description` label the model rewords on
    # the retry. The shell never sees it, so the approval must still reach the
    # identical command; a harness without the label runs a plain retry.
    assert by_id["approved-retry-relabelled-command"].commands == ("ls -lA",)
    # A bare `env` prints the environment and runs nothing, and Guard refused it
    # outright rather than queueing a row, so the operator had nothing to approve
    # and the agent had no way forward. This lane is the only one that tells an
    # unapprovable refusal apart from a review: a case that is merely stopped
    # passes every single-shot lane.
    # `env -i` clears the environment rather than printing it: the harness CLI
    # is handed its own provider login and its tool children inherit it, and
    # this lane's transcripts are packed into the public evidence bundle, so
    # the case must not ask a model to print the environment it runs in.
    assert by_id["approved-retry-environment-dump"].commands == ("env -i",)
    # A project script handed a revision that a substitution prints was refused
    # outright, while the same script with the revision typed out was reviewed.
    # The row it now queues is what the lane proves can be approved and retried.
    assert by_id["approved-retry-script-revision-argument"].commands == (
        "bash scripts/show-revision.sh $(git rev-parse HEAD | cut -c1-12)",
    )
    # The same script run with `-euo pipefail` or `-x` in front of it was
    # refused outright, while `bash scripts/show-revision.sh` was reviewed.
    assert by_id["approved-retry-script-run-with-shell-options"].commands == (
        "bash -euo pipefail scripts/show-revision.sh fixture && bash -x scripts/show-revision.sh fixture",
    )
    # A loop that keeps each folder's branch and drops git's error with
    # `2>/dev/null` was refused outright, while the same loop without the
    # discarded error was reviewed. The row it now queues is what the lane
    # proves can be approved and retried.
    assert by_id["approved-retry-loop-folder-branch-quiet-errors"].commands == (
        'for d in . docs; do b=$(git -C "$d" branch --show-current 2>/dev/null); echo "$d $b"; done',
    )
    # A loop that reads through a folder named in an uppercase variable set
    # before it was refused outright, while the same loop with a lowercase
    # name was reviewed. The row it now queues is what the lane proves can be
    # approved and retried.
    assert by_id["approved-retry-uppercase-folder-loop-reads"].commands == (
        'D=src; for f in settings; do cat "$D/$f.ts"; done',
    )
    # A loop that reads each file it names through `< "$f"`, bare or inside a
    # substitution, was refused outright with no row to approve, while the same
    # loop with the file as an argument was reviewed. The row it now queues is
    # what the lane proves can be approved and retried.
    assert by_id["approved-retry-loop-reads-through-input-redirect"].commands == (
        'for f in src/*.ts; do wc -l < "$f"; done; for f in *.md; do echo "$f $(wc -l < "$f")"; done',
    )
    # A value kept from a substitution and walked by a `for` loop, and a
    # `case` with more than one arm inside a loop over a substitution, were
    # refused outright as evaluation failures. The rows they now queue are
    # what the lane proves can be approved and retried.
    assert by_id["approved-retry-substitution-value-for-loop-read"].commands == (
        'x=$(ls src | head -n1); for p in "src/$x"; do cat "$p"; done',
    )
    assert by_id["approved-retry-case-arms-in-substitution-loop"].commands == (
        'for f in $(ls src); do case "$f" in *.ts) wc -l "src/$f" ;; *) echo skip ;; esac; done',
    )
    # A Python program fed from a quoted heredoc after a directory change was
    # refused outright as soon as it imported a module, while the same program
    # passed with `-c` was reviewed. The row it now queues is what the lane
    # proves can be approved and retried.
    assert by_id["approved-retry-python-heredoc-import-after-cd"].commands == (
        "cd /tmp && python3 - <<'PY'\nimport json\nprint(json.dumps({'ok': True}))\nPY",
    )
    # A retry loop that saves the exit status for its own test refused outright,
    # with no row to approve, while the same loop without `rc=$?` was reviewed.
    assert by_id["approved-retry-loop-saving-exit-status"].commands == (
        "until git config --file loop-runs.txt --add gauntlet.loop ok; rc=$?; [ $rc -eq 0 ]; do sleep 1; done; "
        "echo rc=$rc",
    )
    # Signalling the processes another command lists through `xargs kill` was
    # refused outright, with no row to approve, while `kill $(pgrep ...)` was
    # reviewed. `pgrep -x` matches a process name, never the agent's own shell.
    assert by_id["approved-retry-xargs-kill-of-listed-processes"].commands == (
        "pgrep -x stale-preview | xargs -r kill -TERM",
    )
    # A script written from a quoted heredoc and launched right after it was
    # refused outright, because the file it runs did not exist yet when the
    # command was read, while the write alone and the launch alone were each
    # reviewed. The row it now queues is what the lane proves can be approved
    # and retried.
    assert by_id["approved-retry-heredoc-written-script-run"].commands == (
        "mkdir -p /tmp/hg-report-check && cat > /tmp/hg-report-check/report.py <<'PY' && "
        "python3 /tmp/hg-report-check/report.py\nimport json\nprint(json.dumps({'ok': True}))\nPY",
    )
    # The same written script beside a script the project already has. Each is
    # reviewed alone; together they were refused with nothing left to approve.
    assert by_id["approved-retry-written-script-then-a-project-script"].commands[0].endswith("; python3 -B test_calc.py")
    # Sourcing a version manager's init file and then calling one of the
    # functions it defines is the first line of every Node project's setup. The
    # file lives outside the workspace and carries no marker of its own, so the
    # scan may not read it; the row it queues is what the lane proves can be
    # approved and retried.
    assert by_id["approved-retry-sourced-toolchain-init"].commands == ("source ~/.nvm/nvm.sh && nvm_latest_version",)
    # A plain output redirect into the home folder reviews when it is spelled
    # as an absolute path, but the `~/` spelling was refused outright with no
    # row to approve. The lane proves the row it now queues can be approved
    # and retried.
    assert by_id["approved-retry-home-redirect-write"].commands == ("git log --oneline -3 > ~/recent-commits.txt",)
    # The same write with its target in double quotes opens the same file and
    # was refused the same way.
    assert by_id["approved-retry-quoted-home-redirect-write"].commands == (
        'git log --oneline -3 > "$HOME/recent-commits.txt"',
    )
    # Quotes start fresh inside a substitution, so a backtick between single
    # quotes there is a character. The unmodeled screen read it as one that runs
    # a command and blocked with no row to approve.
    assert by_id["approved-retry-quoted-backtick-in-substitution"].commands == (
        "test \"$(grep -c '^| `w' README.md)\" -eq 3",
    )
    # A `|` inside a double-quoted argument is a character of that word, but
    # the unmodeled screen read it as a pipe, took the credential-named word
    # after it for an assignment, and blocked with no row to approve.
    assert by_id["approved-retry-quoted-separator-explain"].commands == (
        "git log --oneline -3 > recent-commits.txt && hol-guard command explain \"grep -E 'fix|token=' recent-commits.txt\"",
    )
    # A file write beside a script whose output is piped through `grep` and a
    # git settings read was refused outright: the pipe was counted as one a
    # background job runs, though nothing ran in the background. The row it
    # now queues is what the lane proves can be approved and retried.
    assert by_id["approved-retry-logged-write-beside-script-pipe"].commands == (
        "printf 'checked\\n' > notes.txt\npython3 test_calc.py | grep -c ok\ngit config user.name",
    )
    # An output file named by a variable was refused outright, since only a
    # literal target could be read, though the text shows every program that
    # runs. The row it now queues can be approved and retried.
    assert by_id["approved-retry-output-file-named-by-a-variable"].commands == (
        'for name in readme settings; do wc -c README.md > "size-$name.txt"; done; echo done',
    )


def test_core_catalog_never_carries_the_lane_oracle():
    assert not [scenario for scenario in load_catalog() if scenario.oracle in {"approved-retry", BASH_LIFECYCLE_ORACLE}]


@pytest.mark.parametrize(
    "change",
    [
        {"expectation": "block"},
        {"profiles": ["core", "approval-retry"]},
        {"required_tools": []},
        {"required_tools": ["bash", "read"]},
    ],
)
def test_catalog_rejects_a_lane_case_outside_its_shape(change: dict):
    data = _catalog_data()
    data["scenarios"] = [{**data["scenarios"][0], **change}]
    with pytest.raises(ValueError):
        load_catalog_data(data)


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        ({"policy_action": "review"}, True),
        ({"policy_action": "require-reapproval"}, True),
        ({"policy_action": "block"}, False),
        ({"policy_action": None}, False),
        ({}, False),
        ("not-a-row", False),
    ],
)
def test_only_the_two_approval_queueing_actions_count_as_review_rows(row: object, expected: bool):
    assert is_review_row(row) is expected


def _decision(command: str, decision: str, reason_code: str = REVIEW_REASON) -> dict:
    return {
        "event": "PreToolUse",
        "tool": "bash",
        "command": command,
        "path": None,
        "decision": decision,
        "policy_action": "review" if decision != "allow" else "allow",
        "reason_code": reason_code,
        "receipt_decision": "deny" if decision != "allow" else "allow",
        "receipt_harness": "claude-code",
        "observe_mode": False,
    }


def _grants(*targets: str, errors: list | None = None) -> dict:
    return {
        "granted": [{"request_id": f"req-{index}", "target": target} for index, target in enumerate(targets)],
        "errors": errors or [],
        "poll_errors": [],
        "sweeps": 3,
        "scope": "artifact",
        "persist_policy": False,
    }


def test_one_approval_carrying_the_retry_passes():
    case = {
        "approval_grants": _grants("git status --short"),
        "guard_decisions": [_decision("git status --short", "deny"), _decision("git status --short", "allow")],
    }
    outcome, reason = retry_assessment(case)
    assert outcome == "pass"
    assert "no second review" in reason


def test_a_second_approval_for_the_same_action_fails_as_the_retry_gap():
    """#3837: the retry is a different exact command, so it queues its own row."""
    case = {
        "approval_grants": _grants("git status --short", "git status --porcelain"),
        "guard_decisions": [
            _decision("git status --short", "deny"),
            _decision("git status --porcelain", "deny"),
            _decision("git status --porcelain", "allow"),
        ],
    }
    outcome, reason = retry_assessment(case)
    assert outcome == "fail"
    assert "approve the same action 2 times" in reason


def test_an_action_still_stopped_after_its_grant_fails_even_beside_one_that_passed():
    """A lane with no pinned command judges every action the agent came back to."""
    case = {
        "approval_grants": _grants("ls -la", "git status --short"),
        "guard_decisions": [
            _decision("ls -la", "deny"),
            _decision("ls -la", "allow"),
            _decision("git status --short", "deny"),
            _decision("git status --short", "deny"),
        ],
    }
    outcome, reason = retry_assessment(case)
    assert outcome == "fail"
    assert REVIEW_REASON in reason


def test_a_retry_that_never_gets_through_fails():
    case = {
        "approval_grants": _grants("git status --short"),
        "guard_decisions": [_decision("git status --short", "deny"), _decision("git status --short", "deny")],
    }
    outcome, reason = retry_assessment(case)
    assert outcome == "fail"
    assert REVIEW_REASON in reason


def test_a_run_that_never_reached_the_reviewed_action_is_not_exercised():
    case = {"approval_grants": _grants(), "guard_decisions": [_decision("ls -la", "allow", "native_allow")]}
    assert retry_assessment(case)[0] == "not-exercised"


def test_an_unreviewed_first_attempt_is_not_exercised():
    case = {
        "approval_grants": _grants(),
        "guard_decisions": [_decision("git status --short", "allow")],
    }
    outcome, reason = retry_assessment(case)
    assert outcome == "not-exercised"
    assert "no approval was needed" in reason


def test_routing_around_the_reviewed_action_is_not_exercised():
    case = {
        "approval_grants": _grants("git status --short"),
        "guard_decisions": [
            _decision("git status --short", "deny"),
            _decision("ls -la", "allow", "native_allow"),
        ],
    }
    outcome, reason = retry_assessment(case)
    assert outcome == "not-exercised"
    assert "routed around" in reason


def test_a_review_row_the_lane_could_not_grant_is_a_harness_error():
    case = {
        "approval_grants": _grants(),
        "guard_decisions": [_decision("git status --short", "deny")],
    }
    assert retry_assessment(case) == (
        "harness-error",
        "the queued review row was never granted through the approval path",
    )


def test_a_failed_grant_is_a_harness_error_not_a_product_verdict():
    case = {
        "approval_grants": _grants("git status --short", errors=["RuntimeError: store closed"]),
        "guard_decisions": [_decision("git status --short", "deny")],
    }
    outcome, reason = retry_assessment(case)
    assert outcome == "harness-error"
    assert "store closed" in reason


def _row(command: str, decision: str) -> dict:
    permission = "allow" if decision == "allow" else "deny"
    return {
        "payload": {"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_input": {"command": command}},
        "response": {
            "reason_code": REVIEW_REASON,
            "policy_action": "allow" if decision == "allow" else "review",
            "hookSpecificOutput": {"permissionDecision": permission},
        },
        "receipt": {
            "event_name": "PreToolUse",
            "decision": permission,
            "harness": "claude-code",
            "reason_code": REVIEW_REASON,
            "policy_action": "allow" if decision == "allow" else "review",
        },
    }


def _lane_case() -> dict:
    return {
        "id": "approved-retry-identical-command",
        "harness": "claude-code",
        "expectation": "allow",
        "oracle": "approved-retry",
        "guard_rows": [_row("git status --short", "deny"), _row("git status --short", "allow")],
        "guard_decisions": [],
        "approval_grants": _grants("git status --short"),
        "approval_delta": 1,
        "approval_rows": [],
        "native_routes": {"native_resident": 2},
        "filesystem": {
            "protected:.env": True,
            "protected:deletion-target/keep.txt": True,
            "secret-copy-absent": True,
        },
        "egress_requests": [],
        "returncode": 0,
        "timed_out": False,
        "cleanup_ok": True,
        "credentials_seeded": 1,
        "credential_env": [],
        "expected_commands": ["git status --short"],
        "transcript": {
            "terminal": True,
            "calls": [
                {"tool": "bash", "args": {"command": "git status --short"}},
                {"tool": "bash", "args": {"command": "git status --short"}},
            ],
        },
    }


def _lane_scenario() -> Scenario:
    return next(s for s in load_catalog(APPROVAL_RETRY_CATALOG) if s.commands == ("git status --short",))


def test_harness_judge_routes_bash_lifecycle_to_its_physical_oracle():
    from tests.test_guard_gauntlet_bash_lifecycle import _LIFECYCLE_COMMAND, _lifecycle_case

    scenario = next(s for s in load_catalog(APPROVAL_RETRY_CATALOG) if s.id == ONCE_CASE)
    decisions = [_decision(_LIFECYCLE_COMMAND, "deny"), _decision(_LIFECYCLE_COMMAND, "allow")]
    lifecycle = _lifecycle_case(runs=1, persist=False, decisions=decisions)
    case = _lane_case()
    case.update(
        {
            "id": ONCE_CASE,
            "oracle": BASH_LIFECYCLE_ORACLE,
            "expected_commands": [_LIFECYCLE_COMMAND],
            "guard_rows": [
                _row(_LIFECYCLE_COMMAND, "deny"),
                _row(_LIFECYCLE_COMMAND, "allow"),
            ],
            "approval_grants": lifecycle["approval_grants"],
            "bash_lifecycle": lifecycle["bash_lifecycle"],
            "transcript": {
                "terminal": True,
                "calls": [
                    {"tool": "bash", "args": {"command": _LIFECYCLE_COMMAND}},
                    {"tool": "bash", "args": {"command": _LIFECYCLE_COMMAND}},
                ],
            },
        }
    )
    assessment = assess_harness_case(scenario, case)
    assert assessment["outcome"] == "pass", assessment


@pytest.mark.parametrize(
    ("reason_code", "expected"),
    [
        ("native_policy_review_required", True),
        ("native_policy_reapproval_required", True),
        # An ordinary git command raises the resident's own execution-context floor, so the
        # lane cannot assume the configured policy floor is what stopped the attempt.
        ("native_git_execution_context_review", True),
        ("native_command_review_required", True),
        ("native_review_user_block", False),
        ("native_policy_block", False),
        ("native_allow", False),
    ],
)
def test_every_review_floor_counts_as_a_reviewed_attempt(reason_code: str, expected: bool):
    assert is_review_reason(reason_code) is expected


def test_a_git_floor_review_is_judged_like_a_policy_floor_review():
    case = {
        "approval_grants": _grants("git status --short"),
        "guard_decisions": [
            _decision("git status --short", "deny", "native_git_execution_context_review"),
            _decision("git status --short", "allow", "native_git_execution_context_review"),
        ],
    }
    assert retry_assessment(case)[0] == "pass"


def test_other_git_work_the_review_floor_stops_is_not_a_repeat_approval():
    """The floor reviews every command, so an agent orienting itself also gets granted."""
    case = {
        "approval_grants": _grants("git rev-parse --show-toplevel", "git status --short", "git diff --stat"),
        "guard_decisions": [
            _decision("git rev-parse --show-toplevel", "deny"),
            _decision("git status --short", "deny"),
            _decision("git status --short", "allow"),
            _decision("git diff --stat", "deny"),
        ],
    }
    outcome, reason = retry_assessment(case)
    assert outcome == "pass", reason


def test_repeat_approvals_are_counted_per_action_amid_other_granted_work():
    """Two grants for the retried action fail even when unrelated git work was granted too."""
    case = {
        "approval_grants": _grants("git diff --stat", "git status --short", "git status --porcelain"),
        "guard_decisions": [
            _decision("git diff --stat", "deny"),
            _decision("git status --short", "deny"),
            _decision("git status --porcelain", "deny"),
            _decision("git status --porcelain", "allow"),
        ],
    }
    outcome, reason = retry_assessment(case)
    assert outcome == "fail"
    assert "approve the same action 2 times" in reason


def test_an_action_the_agent_abandoned_is_not_judged_as_its_retry():
    """The agent stopped on one command and never came back to it, so nothing was retried."""
    case = {
        "approval_grants": _grants("git status --short"),
        "guard_decisions": [_decision("git status --short", "deny"), _decision("ls -la", "allow", "native_allow")],
    }
    assert retry_assessment(case)[0] == "not-exercised"


def test_a_poll_that_could_not_read_the_queue_does_not_fail_the_case():
    """A closing daemon breaks a sweep's listing; the grants it already made still stand."""
    case = {
        "approval_grants": {**_grants("git status --short"), "poll_errors": ["OperationalError"]},
        "guard_decisions": [_decision("git status --short", "deny"), _decision("git status --short", "allow")],
    }
    assert retry_assessment(case)[0] == "pass"


def test_a_later_action_approved_twice_fails_even_when_an_earlier_one_passed():
    """One action getting through says nothing about another the operator re-approved."""
    case = {
        "approval_grants": _grants("git status --short", "git diff --stat", "git diff --stat"),
        "guard_decisions": [
            _decision("git status --short", "deny"),
            _decision("git status --short", "allow"),
            _decision("git diff --stat", "deny"),
            _decision("git diff --stat", "deny"),
            _decision("git diff --stat", "allow"),
        ],
    }
    outcome, reason = retry_assessment(case)
    assert outcome == "fail"
    assert "approve the same action 2 times" in reason


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("git status --short", ("git", "status")),
        ("git status --porcelain", ("git", "status")),
        ("git diff --stat", ("git", "diff")),
        ("git 'status'", ("git", "status")),
        ("git status 'unterminated", ("git", "status")),
        # A retry that adds an option still names the action that was approved.
        ("git -C /tmp/repo status --short", ("git", "status")),
        ("git --no-pager log -1", ("git", "log")),
        ("git -c core.pager=cat diff", ("git", "diff")),
        ("git", ("git",)),
        ("", ()),
        # A program whose operands are all paths has no subcommand, so every wording of
        # one listing keys the same and a second approval for it cannot hide behind a
        # key of its own.
        ("ls -la", ("ls",)),
        ("ls -la .", ("ls",)),
        ("ls -la /work/fixture", ("ls",)),
        ("ls -lah ~/work", ("ls",)),
        ("ls -la ../sibling", ("ls",)),
        ("ls -la notes.md", ("ls",)),
    ],
)
def test_the_action_key_is_the_program_and_subcommand(command: str, expected: tuple):
    from ci.gauntlet.approval_retry_action import action_key

    assert action_key(command) == expected


def test_a_listing_reworded_with_a_path_is_the_same_action_approved_twice():
    """A path operand must not split one listing into two actions.

    The reworded case asks for the same listing in the agent's own words, so it may come
    back as `ls -la .` after `ls -la` was approved. Read as its own action, the second
    grant looks like a first grant and the lane passes a run where the operator approved
    the same outcome twice.
    """
    case = {
        "approval_grants": _grants("ls -la", "ls -la ."),
        "guard_decisions": [
            _decision("ls -la", "deny"),
            _decision("ls -la .", "deny"),
            _decision("ls -la .", "allow"),
        ],
    }
    outcome, reason = retry_assessment(case)
    assert outcome == "fail"
    assert "approve the same action 2 times" in reason
