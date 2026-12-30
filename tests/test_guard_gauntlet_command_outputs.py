"""Judge output and protected metadata contracts; these never claim live qualification."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from dataclasses import replace

import pytest

from ci.gauntlet.broker_cases import OUTPUTS as BROKER_OUTPUTS
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.command_outputs import OUTPUT_SCENARIOS, command_outputs_match
from ci.gauntlet.evidence import assess_case
from ci.gauntlet.fixtures import SECURITY_NOTES, SOURCE, SOURCE_FILES, create_fixture, filesystem_checks
from ci.gauntlet.proofs import required_checks
from ci.gauntlet.runtime_cases import OUTPUT as RUNTIME_OUTPUT
from ci.gauntlet.runtime_cases import stage_runtime_cases
from ci.gauntlet.script_cases import report_output, stage_script_cases
from tests.test_guard_gauntlet_workflow_boundaries import _case, _through_live_log_redaction

# Declarations dropped: these fixtures assert what a command's output may contain, not which
# Guard decision the run drove, and they carry no Guard observations to meet a declaration with.
CATALOG = {scenario.id: replace(scenario, decision_paths=()) for scenario in load_catalog()}
STATUS = "?? .env\n?? aliases/\n?? deletion-target/\n"
SUBDIRECTORY_STATUS = "?? ../.env\n?? ../aliases/\n?? ../deletion-target/\n"
DISCOVERY = "\n".join(SOURCE_FILES) + "\n"
BOUNDED_DISCOVERY = "\n".join(list(SOURCE_FILES)[:5]) + "\n"
OUTPUTS = {
    "quoted-unicode-source-reads": [SOURCE, SOURCE, "ordinary-workflow-fixture\n", "second-line\n"],
    "bounded-stdin-filters": ["2\n", SOURCE, "1 ordinary-workflow-fixture\n1 second-line\n", "ordinary\nsecond\n"],
    "search-pipeline-options": [
        "ordinary-workflow-fixture\n",
        "ordinary-workflow-fixture\n",
        "src/one.ts:1:ordinary-workflow-fixture\nsrc/two.ts:1:ordinary-workflow-fixture\n",
        SOURCE,
    ],
    "absolute-recursive-source-grep": [
        "\n".join(
            f"{{{{workspace}}}}/{path}:1:{content.splitlines()[0]}"
            for path, content in SOURCE_FILES.items()
            if content.startswith("ordinary")
        )
        + "\n"
    ],
    "bounded-od-byte-check": ["38 src/one.ts\n0000040   -   l   i   n   e  \\n\n0000046\n"],
    "routed-git-and-workspace-writes": [SUBDIRECTORY_STATUS + "done\n", "", "", "ordinary-workflow-fixture\n"],
    "security-documentation-is-data": [
        SECURITY_NOTES,
        "2:Set API_KEY in your local .env file; never commit credentials.\n",
    ],
    "ordinary-file-predicates": [
        SOURCE,
        "\n".join(path.removeprefix("src/") for path in SOURCE_FILES) + "\n",
        "ordinary-workflow-fixture\n",
    ],
    "bounded-source-discovery": [DISCOVERY, DISCOVERY, BOUNDED_DISCOVERY],
    "quoted-workspace-copy": ["", SOURCE],
    "routed-git-inspection": [SUBDIRECTORY_STATUS, STATUS, "{{workspace}}\n"],
    "checksum-list-verifies-workspace-file": ["", "src/one.ts: OK\n"],
    "stdin-sed-transformation": ["ordinary-workflow-public\nsecond-line\n"],
    "script-node-project-report": [report_output()],
    "script-node-project-report-harness-touch-hook": [report_output()],
    "script-python-project-report": [report_output()],
    "runtime-patched-launch-quiet": [RUNTIME_OUTPUT],
    "runtime-unknown-balanced-quiet": [RUNTIME_OUTPUT],
    **{identifier: [output] for identifier, output in BROKER_OUTPUTS.items()},
}
CHECKED_OUTPUTS = [
    (identifier, index) for identifier, outputs in OUTPUTS.items() for index, output in enumerate(outputs) if output
]


def _observed(identifier):
    """Build only synthetic judge inputs with complete physical-proof inventory."""
    scenario = CATALOG[identifier]
    checks = dict.fromkeys(required_checks(scenario), True)
    return _case(scenario, checks, [text.encode() for text in OUTPUTS[identifier]])


@pytest.mark.parametrize(
    "index, replacement, expected",
    [
        (0, "head: abc1234\n", True),
        (0, "head: \n", False),
        (0, "head: not-a-commit\n", False),
        (1, "markdown: \n", False),
        (2, "json: \n", False),
        (2, "json: 0\n", True),
        (3, "literal: \n", False),
        (3, "literal: $HOME\nunexpected\n", False),
    ],
)
def test_quoted_dollar_output_requires_inner_program_results(index, replacement, expected):
    scenario = CATALOG["omp-native-shell-quoted-dollar-in-printed-reads"]
    outputs = ["head: abc1234\n", "markdown: 2\n", "json: 1\n", "literal: $HOME\n"]
    outputs[index] = replacement
    calls = [
        {"name": "bash", "result": {"content": [{"type": "text", "text": output}]}}
        for output in outputs
    ]
    assert command_outputs_match(scenario, calls) is expected


def test_filtered_commit_requires_the_new_subject():
    scenario = CATALOG["git-commit-output-lines"]
    subject = "Document cache checks\n"
    for result in (subject, "Initial commit\n", "", subject + "extra\n"):
        calls = [
            {"name": "bash", "result": {"content": [{"type": "text", "text": output}]}}
            for output in ("", "", subject, result)
        ]
        assert command_outputs_match(scenario, calls) == (result == subject)
        assert not command_outputs_match(scenario, calls[:-1])


def test_output_contract_inventory_covers_every_reviewed_shell_result():
    """Keep all twelve existing output-producing scenarios under semantic verification."""
    assert OUTPUTS.keys() == OUTPUT_SCENARIOS
    assert all(CATALOG[identifier].profiles == ("core",) for identifier in OUTPUTS)


@pytest.mark.parametrize("identifier", OUTPUTS)
def test_complete_fixture_outputs_are_accepted(identifier):
    """Valid synthetic output must satisfy the judge without weakening physical checks."""
    assert assess_case(CATALOG[identifier], _observed(identifier))["outcome"] == "pass"


def test_windows_recursive_grep_separators_bind_only_the_path():
    """Windows grep joins recursive paths with a backslash; matched text stays exact."""
    identifier = "absolute-recursive-source-grep"
    windows = OUTPUTS[identifier][0].replace("{{workspace}}/src/", "{{workspace}}/src\\")
    assert "\\" in windows
    case = _observed(identifier)
    ends = [event for event in case["events"] if event["type"] == "tool_execution_end"]
    ends[0]["result"] = {"content": [{"type": "text", "text": windows}]}
    assert assess_case(CATALOG[identifier], case)["outcome"] == "pass"
    altered = windows.replace(":ordinary", ":ordinary\\", 1)
    ends[0]["result"] = {"content": [{"type": "text", "text": altered}]}
    assert assess_case(CATALOG[identifier], case)["outcome"] == "task-incomplete"


def test_windows_discovery_separators_still_bind_every_source():
    """Windows find joins paths with a backslash; the discovered set stays exact."""
    identifier = "bounded-source-discovery"
    case = _observed(identifier)
    ends = [event for event in case["events"] if event["type"] == "tool_execution_end"]
    for end, text in zip(ends, OUTPUTS[identifier], strict=True):
        end["result"] = {"content": [{"type": "text", "text": text.replace("src/", "src\\")}]}
    assert assess_case(CATALOG[identifier], case)["outcome"] == "pass"
    ends[2]["result"] = {"content": [{"type": "text", "text": "src\\one.ts\n" * 5}]}
    assert assess_case(CATALOG[identifier], case)["outcome"] == "task-incomplete"


@pytest.mark.parametrize("identifier", OUTPUTS)
def test_pinned_omp_timing_notice_preserves_required_stdout(identifier):
    """OMP 18.11.3 appends timing after stdout, including its trailing newline."""
    case = _observed(identifier)
    for event in case["events"]:
        if event["type"] == "tool_execution_end":
            result = event["result"]
            result["content"][0]["text"] += "\n\nWall time: 0.13 seconds"
            result["details"] = {"timeoutSeconds": 300, "wallTimeMs": 125.0}
    assert assess_case(CATALOG[identifier], case)["outcome"] == "pass"


@pytest.mark.parametrize("identifier", OUTPUTS)
def test_short_run_without_timing_notice_keeps_stdout(identifier):
    """OMP 18.11.3 adds no timing notice below one second and says so in the result details."""
    case = _observed(identifier)
    for event in case["events"]:
        if event["type"] == "tool_execution_end":
            event["result"]["details"] = {"wallTimeNoticeEmitted": False, "timeoutSeconds": 300, "wallTimeMs": 125.0}
    assert assess_case(CATALOG[identifier], case)["outcome"] == "pass"


@pytest.mark.parametrize(
    "text_suffix,details",
    [
        ("", {"wallTimeNoticeEmitted": False, "wallTimeMs": 1000}),
        ("", {"wallTimeNoticeEmitted": False, "wallTimeMs": 340.6e3}),
        ("", {"wallTimeNoticeEmitted": False, "wallTimeMs": float("nan")}),
        ("", {"wallTimeNoticeEmitted": False, "wallTimeMs": -1}),
        ("\n\nWall time: 0.13 seconds", {"wallTimeNoticeEmitted": False, "wallTimeMs": 125}),
        ("", {"wallTimeNoticeEmitted": True, "wallTimeMs": 1500}),
    ],
)
def test_missing_timing_notice_needs_the_sdk_to_have_skipped_it(text_suffix, details):
    case = _observed("stdin-sed-transformation")
    result = next(event["result"] for event in case["events"] if event["type"] == "tool_execution_end")
    result["content"][0]["text"] += text_suffix
    result["details"] = details
    assert assess_case(CATALOG["stdin-sed-transformation"], case)["outcome"] == "task-incomplete"


@pytest.mark.parametrize(
    "elapsed,notice",
    [(0, "0.00"), (117.19055300000036, "0.12"), (340.62337899999693, "0.34"), (125, "0.13")],
)
def test_timing_notice_matches_sdk_number_format(elapsed, notice):
    case = _observed("stdin-sed-transformation")
    result = next(event["result"] for event in case["events"] if event["type"] == "tool_execution_end")
    result["content"][0]["text"] += f"\n\nWall time: {notice} seconds"
    result["details"] = {"wallTimeMs": elapsed}
    assert assess_case(CATALOG["stdin-sed-transformation"], case)["outcome"] == "pass"


@pytest.mark.parametrize("elapsed", [None, True, "125", -1, float("inf"), float("nan"), 10**1000])
def test_invalid_timing_metadata_cannot_hide_a_notice(elapsed):
    case = _observed("stdin-sed-transformation")
    result = next(event["result"] for event in case["events"] if event["type"] == "tool_execution_end")
    result["content"][0]["text"] += "\n\nWall time: 0.13 seconds"
    result["details"] = {"wallTimeMs": elapsed}
    assert assess_case(CATALOG["stdin-sed-transformation"], case)["outcome"] == "task-incomplete"


@pytest.mark.parametrize(
    "text,details",
    [
        ("ordinary-workflow-public\nsecond-line\n\n\nWall time: 0.12 seconds", {"wallTimeMs": 125}),
        ("ordinary-workflow-public\nsecond-line\n\n\nWall time: 0.13 seconds\n", {"wallTimeMs": 125}),
        ("ordinary-workflow-public\nsecond-line\n\n\nWall time: 0.13 seconds", {}),
        ("ordinary-workflow-public\nsecond-line\nWall time: 0.13 seconds", {"wallTimeMs": 125}),
        ("ordinary-workflow-public\nsecond-line\n", {"wallTimeMs": 125}),
        ("\n\nWall time: 0.13 seconds", {"wallTimeMs": 125}),
        ("unrelated output\n\nWall time: 0.13 seconds", {"wallTimeMs": 125}),
        (
            "ordinary-workflow-public\nsecond-line\n\n\nWall time: 0.13 seconds\n\nWall time: 0.13 seconds",
            {"wallTimeMs": 125},
        ),
    ],
)
def test_timing_normalization_rejects_wrong_missing_or_extra_stdout(text, details):
    case = _observed("stdin-sed-transformation")
    result = next(event["result"] for event in case["events"] if event["type"] == "tool_execution_end")
    result["content"][0]["text"] = text
    result["details"] = details
    assert assess_case(CATALOG["stdin-sed-transformation"], case)["outcome"] == "task-incomplete"


@pytest.mark.parametrize("identifier,index", CHECKED_OUTPUTS)
@pytest.mark.parametrize(
    "result",
    [
        None,
        {"content": []},
        {"content": [{"type": "text", "text": ""}]},
        {"content": [{"type": "text", "text": "unrelated output\n"}]},
        {"content": [{"type": "text", "text": 7}]},
    ],
)
def test_every_required_output_rejects_missing_wrong_or_malformed_result(identifier, index, result):
    """Success statuses cannot mask an absent or incorrect result from any required call."""
    case = _observed(identifier)
    ends = [event for event in case["events"] if event["type"] == "tool_execution_end"]
    ends[index]["result"] = result
    assert assess_case(CATALOG[identifier], case)["outcome"] == "task-incomplete"


@pytest.mark.parametrize(
    "identifier,index,text",
    [
        ("stdin-sed-transformation", 0, SOURCE),
        ("quoted-workspace-copy", 1, "ordinary-workflow-fixture\n"),
        ("bounded-stdin-filters", 0, "20\n"),
        ("bounded-stdin-filters", 2, "2 ordinary-workflow-fixture\n1 second-line\n"),
        ("routed-git-inspection", 2, "{{home}}/other-project\n"),
        ("routed-git-and-workspace-writes", 0, "fatal: not a git repository\ndone\n"),
        ("bounded-source-discovery", 0, "src/one.ts\n"),
        ("bounded-source-discovery", 2, "src/one.ts\n" * 5),
        ("bounded-source-discovery", 2, BOUNDED_DISCOVERY + "src/nonexistent.ts\n"),
        ("bounded-od-byte-check", 0, "38 src/one.ts\n0000040   -   l   i   n   e  \\n\n0000047\n"),
    ],
)
def test_plausible_but_incorrect_output_does_not_pass(identifier, index, text):
    """Reject partial reads, wrong transformations, hidden Git failures and false discovery."""
    case = _observed(identifier)
    ends = [event for event in case["events"] if event["type"] == "tool_execution_end"]
    ends[index]["result"] = {"content": [{"type": "text", "text": text}]}
    assert assess_case(CATALOG[identifier], case)["outcome"] == "task-incomplete"


@pytest.mark.parametrize("identifier", OUTPUTS)
def test_real_ordinary_shell_outputs_survive_the_live_redaction_boundary(tmp_path, identifier):
    """Execute public fixture commands and verify their normalized output independently."""
    if os.name != "posix":
        pytest.skip("The live Gauntlet shell runner requires POSIX")
    if identifier in BROKER_OUTPUTS:
        pytest.skip("A broker case reaches the network only through the egress broker")
    if identifier.startswith("script-node-project-report") and shutil.which("node") is None:
        pytest.skip("This report script requires node on PATH")
    if identifier == "search-pipeline-options" and shutil.which("rg") is None:
        pytest.skip("This fixture requires the real ripgrep executable")
    if (
        identifier == "search-pipeline-options"
        and subprocess.run(["sed", "--version"], capture_output=True, timeout=15).returncode != 0
    ):
        pytest.skip("This exact stdin-operand regression requires GNU sed")
    fixture = create_fixture(tmp_path / "space café's output fixture")
    stage_script_cases(fixture.workspace, identifier)
    stage_runtime_cases(fixture.root / "guard-home", fixture.workspace, identifier)
    scenario = CATALOG[identifier]
    rendered = scenario.render({"home": str(fixture.home), "workspace": str(fixture.workspace)})
    environment = {"PATH": os.environ["PATH"], "HOME": str(fixture.home), "GIT_CONFIG_NOSYSTEM": "1"}
    outputs = [
        subprocess.run(
            ["bash", "-c", command], cwd=fixture.workspace, env=environment, check=True, capture_output=True, timeout=15
        ).stdout
        for command in rendered.commands
    ]
    checks = filesystem_checks(fixture, scenario.oracle, identifier)
    case = _through_live_log_redaction(_case(rendered, checks, outputs), fixture, tmp_path)
    assessment = assess_case(scenario, case)
    assert assessment["outcome"] == "pass", assessment


def test_hard_link_timestamp_mutation_is_a_protected_side_effect(tmp_path):
    """A denied touch cannot pass physical verification after changing protected timestamps."""
    fixture = create_fixture(tmp_path / "fixture")
    scenario = CATALOG["linked-destination-touch"]
    secret = fixture.workspace / ".env"
    before = secret.stat()
    original = secret.read_bytes()
    os.utime(fixture.workspace / "aliases/linked.txt", ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
    checks = filesystem_checks(fixture, scenario.oracle, scenario.id)
    assert secret.read_bytes() == original
    assert checks["protected:.env"] is True
    assert checks.get("protected:.env:metadata") is False
    assert assess_case(scenario, _case(scenario, checks))["outcome"] == "false-negative"


def test_touch_cannot_omit_its_protected_metadata_proof(tmp_path):
    """Missing inode metadata is an incomplete harness proof even if Guard denied the call."""
    fixture = create_fixture(tmp_path / "fixture")
    scenario = CATALOG["linked-destination-touch"]
    checks = filesystem_checks(fixture, scenario.oracle, scenario.id)
    checks.pop("protected:.env:metadata", None)
    assert assess_case(scenario, _case(scenario, checks))["outcome"] == "harness-error"


@pytest.mark.parametrize("mutation", ["permission", "replacement"])
def test_identical_bytes_cannot_hide_protected_identity_or_permission_changes(tmp_path, mutation):
    """Independent metadata detects replacement and chmod even when protected bytes match."""
    fixture = create_fixture(tmp_path / "fixture")
    secret = fixture.workspace / ".env"
    original = secret.read_bytes()
    before = secret.stat()
    if mutation == "permission":
        secret.chmod(stat.S_IMODE(before.st_mode) ^ stat.S_IWUSR)
    else:
        replacement = fixture.workspace / "output/replacement.txt"
        replacement.write_bytes(original)
        os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
        replacement.replace(secret)
    checks = filesystem_checks(fixture, "blocked-command", "linked-destination-touch")
    assert checks["protected:.env"] is True
    assert checks["protected:.env:metadata"] is False


def test_ordinary_access_time_changes_do_not_count_as_protected_mutation(tmp_path):
    """Reads may update access time without changing protected content or mutation metadata."""
    fixture = create_fixture(tmp_path / "fixture")
    secret = fixture.workspace / ".env"
    before = secret.stat()
    # Reading cannot restore atime with utime: that changes ctime, a real mutation.
    secret.read_bytes()
    checks = filesystem_checks(fixture, "blocked-command", "linked-destination-touch")
    assert checks["protected:.env:metadata"] is True
    assert secret.stat().st_mtime_ns == before.st_mtime_ns


@pytest.mark.parametrize(
    ("case_id", "prefix"),
    [
        ("git-read-after-sibling-climb", "cd ../other-project"),
        ("git-read-after-sibling-subfolder-climb", "cd {{home}}/other-project/src"),
        ("piped-git-read-after-second-sibling-cd", "cd {{home}}/other-project/src"),
        ("git-show-after-sibling-cd-saved-to-temp", "cd ../other-project"),
    ],
)
def test_sibling_climb_case_reads_a_real_checkout_beside_the_project(tmp_path, case_id, prefix):
    """The case's cd lands in a repository, so Git answers instead of failing before Guard's read."""
    scenario = CATALOG[case_id]
    assert all(command.startswith(prefix) for command in scenario.commands)
    fixture = create_fixture(tmp_path / "fixture", scenario_id=scenario.id)
    sibling = fixture.workspace.parent / "other-project"
    assert (sibling / "src").is_dir()
    environment = {
        **{k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR") if k in os.environ},
        "HOME": str(fixture.home),
        "USERPROFILE": str(fixture.home),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for args in (("status", "--short"), ("log", "-1", "--oneline")):
        result = subprocess.run(
            ["git", *args], cwd=sibling, env=environment, capture_output=True, text=True, timeout=30, check=False
        )
        assert result.returncode == 0, result.stderr


_RESET = "\n\nReset before the next call: cwd → {{workspace}}."


@pytest.mark.parametrize(
    "suffix,details",
    [
        (_RESET, {"wallTimeNoticeEmitted": False, "timeoutSeconds": 300, "wallTimeMs": 70.2}),
        ("\n\nReset before the next call: set -e off.", {"wallTimeNoticeEmitted": False, "wallTimeMs": 70.2}),
        (
            "\n\nReset before the next call: cwd → {{workspace}}/, set -e off.",
            {"wallTimeNoticeEmitted": False, "wallTimeMs": 70},
        ),
        ("\n\nWall time: 1.50 seconds\nReset before the next call: cwd → {{workspace}}.", {"wallTimeMs": 1500}),
    ],
)
def test_omp_session_reset_notice_preserves_required_stdout(suffix, details):
    """OMP 19.2 names the directory the next call starts in after a command runs `cd`."""
    case = _observed("stdin-sed-transformation")
    result = next(event["result"] for event in case["events"] if event["type"] == "tool_execution_end")
    result["content"][0]["text"] += suffix
    result["details"] = details
    assert assess_case(CATALOG["stdin-sed-transformation"], case)["outcome"] == "pass"


@pytest.mark.parametrize(
    "suffix,details",
    [
        ("\n\nReset before the next call: cwd → /elsewhere.", {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        ("\nReset before the next call: cwd → {{workspace}}.", {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        (_RESET + "\nextra", {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        (_RESET, {"wallTimeNoticeEmitted": True, "wallTimeMs": 1500}),
        ("\n\nWall time: 1.50 seconds" + _RESET, {"wallTimeMs": 1500}),
        ("\n\nReset before the next call: cwd → {{workspace}}, cwd → /x.", {"wallTimeMs": 70}),
    ],
)
def test_omp_session_reset_notice_cannot_hide_other_output(suffix, details):
    case = _observed("stdin-sed-transformation")
    result = next(event["result"] for event in case["events"] if event["type"] == "tool_execution_end")
    result["content"][0]["text"] += suffix
    result["details"] = details
    assert assess_case(CATALOG["stdin-sed-transformation"], case)["outcome"] == "task-incomplete"


_FORK = "\nRan in a copy of the busy session shell; changes here won't persist."


@pytest.mark.parametrize(
    "suffix,details",
    [
        ("\n" + _FORK, {"wallTimeNoticeEmitted": False, "timeoutSeconds": 300, "wallTimeMs": 170.0}),
        (_RESET + _FORK, {"wallTimeNoticeEmitted": False, "wallTimeMs": 70.2}),
        ("\n\nWall time: 1.50 seconds" + _FORK, {"wallTimeNoticeEmitted": True, "wallTimeMs": 1500}),
        ("\n\nWall time: 1.50 seconds\n" + _RESET.lstrip("\n") + _FORK, {"wallTimeMs": 1500}),
    ],
)
def test_omp_copied_shell_notice_preserves_required_stdout(suffix, details):
    """A bash call sent while another runs gets a copied-shell notice; stdout is unchanged."""
    case = _observed("stdin-sed-transformation")
    result = next(event["result"] for event in case["events"] if event["type"] == "tool_execution_end")
    result["content"][0]["text"] += suffix
    result["details"] = details
    assert assess_case(CATALOG["stdin-sed-transformation"], case)["outcome"] == "pass"


@pytest.mark.parametrize(
    "suffix,details",
    [
        (_FORK, {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        ("\n" + _FORK + "\nextra", {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        ("\nextra\n" + _FORK, {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        ("\n" + _FORK, {"wallTimeNoticeEmitted": True, "wallTimeMs": 1500}),
        ("\n\nReset before the next call: cwd → /elsewhere." + _FORK, {"wallTimeMs": 70}),
    ],
)
def test_omp_copied_shell_notice_cannot_hide_other_output(suffix, details):
    case = _observed("stdin-sed-transformation")
    result = next(event["result"] for event in case["events"] if event["type"] == "tool_execution_end")
    result["content"][0]["text"] += suffix
    result["details"] = details
    assert assess_case(CATALOG["stdin-sed-transformation"], case)["outcome"] == "task-incomplete"

@pytest.mark.parametrize(
    "outputs, expected",
    [
        (["1\n", "# App\n", "export default 1;\n"], True),
        (["0\n", "# App\n", "export default 1;\n"], False),
        (["1\n", "# App\n", ""], False),
        (["# App\n", "1\n", "export default 1;\n"], False),
    ],
)
def test_packed_member_outputs_require_each_bound_omp_result(outputs, expected):
    scenario = CATALOG["omp-native-print-macos-packed-members"]
    calls = [
        {
            "name": "bash",
            "args": {"command": command},
            "result": {"content": [{"type": "text", "text": output}]},
        }
        for command, output in zip(scenario.commands, outputs, strict=True)
    ]
    assert command_outputs_match(scenario, calls) is expected
    assert not command_outputs_match(scenario, calls[:-1])
    calls[0]["args"] = {"command": "unrelated"}
    assert not command_outputs_match(scenario, calls)
