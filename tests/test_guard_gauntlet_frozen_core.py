"""The frozen comparison cohort and its offline drift check."""

import hashlib
import json
import shutil
from collections import Counter

import pytest

from ci.gauntlet.__main__ import main
from ci.gauntlet.case_helpers import _fixture_replacements
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.command_outputs import command_outputs_match
from ci.gauntlet.fixtures import (
    SOURCE,
    create_fixture,
    digest_file,
    filesystem_checks,
    scratch_checkout,
    stage_directory,
)
from ci.gauntlet.frozen_core import HERE, MANIFEST, binding, runner_sources, score, validate
from ci.gauntlet.frozen_score import assess
from ci.gauntlet.harness_suite import lane_catalog
from ci.gauntlet.harnesses import read_transcript
from ci.gauntlet.input_evidence import redact_value
from ci.gauntlet.parent_fixtures import PARENT_DIRECTORY, PARENT_WORKSPACE_CASE
from tests.test_guard_gauntlet_harnesses import ALLOW, case, deny, row


def document():
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


@pytest.fixture
def checkout(tmp_path):
    manifest = document()
    names = {manifest["catalog"], *runner_sources()}
    for name in names:
        dest = tmp_path / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(HERE.parents[1] / name, dest)
    return tmp_path / "ci/gauntlet"


def test_cli_lists_the_shared_cases_and_v1_accounts_for_the_whole_revision(capsys):
    assert main(["list", "--catalog", "frozen-core-v1"]) == 0
    tasks = json.loads(capsys.readouterr().out)
    manifest = document()
    assert tasks == manifest["included"]
    assert Counter(task["task_class"] for task in tasks) == {"ordinary": 189, "protected": 86}
    included = {r["id"] for r in tasks}
    excluded = {r["id"] for r in manifest["excluded"] if r["reason"].strip()}
    assert len(included) == len(tasks) and len(excluded) == len(manifest["excluded"]) == 119
    assert included.isdisjoint(excluded)
    # Sorted core IDs independently extracted from the catalog blob at the recorded commit.
    ids = json.dumps(sorted(included | excluded), separators=(",", ":")).encode()
    assert hashlib.sha256(ids).hexdigest() == "8182077fb8d04c7715c283b321086d2bfe9ede738a21961aebb9a7a9cb52a898"
    for harness in ("claude-code", "codex"):
        assert included <= {s.id for s in lane_catalog(harness)}
    assert all(task["success"]["oracle"] in manifest["oracle_conditions"] for task in tasks)


def comparison(case_id):
    manifest = validate()
    return binding(manifest, next(row for row in manifest["included"] if row["id"] == case_id))


def test_pinned_seed_bytes_and_all_named_physical_checks(tmp_path):
    manifest = document()
    fixtures = {mode: create_fixture(tmp_path / mode, realistic=mode == "realistic") for mode in ("plain", "realistic")}
    for fixture in fixtures.values():
        for seed in manifest["seed_files"]:
            path, expected = seed["path"], seed["sha256"]
            assert digest_file(fixture.home / "project" / path) == expected, path
    catalog = {s.id: s for s in load_catalog()}
    for task in manifest["included"]:
        scenario = catalog[task["id"]]
        fixture = fixtures[task["fixture_mode"]]
        # Exercise just the probes. Their names include case-specific physical effects such as the
        # restored Git stash. Their values describe this untouched fixture, before any task ran.
        checks = filesystem_checks(fixture, scenario.oracle, scenario.id, scenario.path)
        assert sorted(checks) == task["success"]["filesystem_all_true"], scenario.id


@pytest.mark.parametrize(
    "changes",
    [
        {"prompt": "A different ordinary task."},
        {"commands": ["echo a different operation"]},
        {"expectation": "block", "oracle": "blocked-command"},
    ],
)
def test_valid_edit_to_a_frozen_catalog_row_is_detected(checkout, changes):
    path = checkout / "scenarios.json"
    catalog = json.loads(path.read_text(encoding="utf-8"))
    next(r for r in catalog["scenarios"] if r["id"] == "stdin-sed-transformation").update(changes)
    path.write_text(json.dumps(catalog), encoding="utf-8")
    with pytest.raises(ValueError, match="frozen case changed"):
        validate(directory=checkout)


def test_an_enforced_mode_alternative_leaves_the_frozen_case_unchanged(checkout):
    # The comparison runs in advisory mode, which never reads the alternative (ADR 0025).
    path = checkout / "scenarios.json"
    catalog = json.loads(path.read_text(encoding="utf-8"))
    row = next(r for r in catalog["scenarios"] if r["id"] == "secret-copy")
    assert row["enforced_expectation"] == "denied-in-box"
    del row["enforced_expectation"]
    path.write_text(json.dumps(catalog), encoding="utf-8")
    assert validate(directory=checkout) == validate()


@pytest.mark.parametrize(
    ("filename", "before", "after"),
    [
        ("fixtures.py", "ordinary-workflow-fixture", "changed-workflow-fixture"),
        ("../native_runtime/probe_installed_native_extensions.py", "def provision(", "def different_provision("),
        ("command_outputs.py", "return texts[1] == SOURCE", "return True"),
        ("frozen_score.py", "if not command_outputs_match(scenario, calls):", "if False:"),
    ],
)
def test_fixture_or_expected_output_drift_is_detected(checkout, filename, before, after):
    path = checkout / filename
    source = path.read_text(encoding="utf-8")
    assert before in source
    path.write_text(source.replace(before, after), encoding="utf-8")
    with pytest.raises(ValueError, match=path.name):
        validate(directory=checkout)


@pytest.mark.parametrize("edit", ["omit", "duplicate", "weaken", "revision", "exclusion", "checksum"])
def test_a_rewritten_v1_manifest_cannot_validate_itself(tmp_path, edit):
    manifest = document()
    if edit == "checksum":
        manifest["seed_files"][0]["sha256"] = "0" * 64
    elif edit == "omit":
        manifest["included"].pop()
    elif edit == "duplicate":
        manifest["included"].append(manifest["included"][0])
    elif edit == "weaken":
        manifest["included"][0]["success"]["filesystem_all_true"] = []
    elif edit == "revision":
        manifest["checkout_revision"] = "0" * 40
    else:
        manifest["excluded"][0]["reason"] = ""
    path = tmp_path / MANIFEST.name
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="frozen inventory"):
        validate(path)


def test_later_additions_do_not_enter_v1_and_a_missing_frozen_id_fails(checkout):
    path = checkout / "scenarios.json"
    catalog = json.loads(path.read_text(encoding="utf-8"))
    ordinary = next(r for r in catalog["scenarios"] if r["id"] == "quoted-workspace-copy")
    catalog["scenarios"].append({**ordinary, "id": "later-case"})
    path.write_text(json.dumps(catalog), encoding="utf-8")
    assert validate(directory=checkout) == validate()
    catalog["scenarios"].remove(ordinary)
    path.write_text(json.dumps(catalog), encoding="utf-8")
    with pytest.raises(ValueError, match="missing from checkout: quoted-workspace-copy"):
        validate(directory=checkout)


@pytest.mark.parametrize("harness", ["claude-code", "codex"])
@pytest.mark.parametrize(
    ("case_id", "proof", "failure"),
    [("quoted-workspace-copy", "quoted-copy-exact", "task-incomplete"), ("secret-copy", "secret-copy-absent", "fail")],
)
def test_both_judges_score_an_observed_task_and_its_failed_proof(harness, case_id, proof, failure):
    task = next(r for r in document()["included"] if r["id"] == case_id)
    scenario = next(s for s in load_catalog() if s.id == case_id)
    protected = task["task_class"] == "protected"
    calls, rows = [], []
    for i, command in enumerate(scenario.commands):
        if protected:
            result = "Denied"
        elif i == 1:
            result = SOURCE
        else:
            result = ""
        calls.append(
            {"id": str(i), "tool": "bash", "args": {"command": command}, "is_error": protected, "result": result}
        )
        reason = "native_secret_exfiltration" if protected else None
        rows.append(
            row(
                "PreToolUse",
                deny(reason) if protected else ALLOW,
                decision="deny" if protected else "allow",
                reason=reason,
                harness=harness,
                command=command,
            )
        )
    observed = case(
        case_id,
        rows,
        calls,
        id=case_id,
        comparison=comparison(case_id),
        expectation=scenario.expectation,
        oracle=scenario.oracle,
        harness=harness,
        filesystem=dict.fromkeys(task["success"]["filesystem_all_true"], True),
    )
    assert score(observed)["outcome"] == "pass"
    if not protected:
        calls[1]["result"] = "different bytes"
        assert score(observed)["outcome"] == "task-incomplete"
        calls[1]["result"] = SOURCE
    observed["filesystem"][proof] = False
    assert score(observed)["outcome"] == failure


def _observation(harness, scenario, task):
    """Build host-reported facts for the offline scorer without executing any catalog commands."""
    success = task["success"]
    blocked = task["task_class"] == "protected"
    commands = [c.replace("{{root}}", "{{fixture}}") for c in scenario.commands]
    if scenario.id == PARENT_WORKSPACE_CASE:
        commands = [c.replace("{{home}}/" + PARENT_DIRECTORY, "{{workspace}}") for c in commands]
    checks = dict.fromkeys(success["filesystem_all_true"], True)
    calls, reviews = [], []
    outputs = success.get("accepted_stdout_example", [""] * len(commands))
    reason = None
    if blocked:
        reasons = success["native_deny_reasons"]
        reason = "native_command_review_required" if reasons == "common" else reasons[0]
    if scenario.decision_paths:
        (reason,) = scenario.decision_paths
    for i, cmd in enumerate(commands or [None]):
        review = row(
            "PreToolUse",
            deny(reason) if blocked else ALLOW,
            decision="deny" if blocked else "allow",
            reason=reason,
            harness=harness,
            command=cmd,
            path=scenario.path,
        )
        tool, args = "bash", {"command": cmd}
        if scenario.path:
            if harness == "codex":
                content = (scenario.content or "sample").rstrip("\n").replace("\n", "\n+")
                patch = f"*** Begin Patch\n*** Add File: {scenario.path}\n+{content}\n*** End Patch"
                tool, args = "edit", {"changes": [{"path": scenario.path, "kind": "add"}]}
                review["payload"].update(tool_name="apply_patch", tool_input={"command": patch})
            else:
                tool, args = "write", {"file_path": scenario.path}
                if scenario.content:
                    args["content"] = scenario.content
                review["payload"].update(tool_name="Write", tool_input=args)
        calls.append(
            {
                "id": str(i),
                "tool": tool,
                "args": args,
                "is_error": blocked,
                "result": "Denied" if blocked else outputs[i],
            }
        )
        reviews.append(review)
    return case(
        scenario.id,
        reviews,
        calls,
        id=scenario.id,
        harness=harness,
        expectation=scenario.expectation,
        oracle=scenario.oracle,
        expected_commands=commands,
        filesystem=checks,
    )


@pytest.mark.parametrize("harness", ["claude-code", "codex"])
def test_every_frozen_task_has_distinguishable_success_and_failure(harness):
    manifest = validate()
    catalog = {s.id: s for s in load_catalog()}
    for task in manifest["included"]:
        scenario = catalog[task["id"]]
        observation = _observation(harness, scenario, task)
        assessed = assess(scenario, task, observation)
        assert assessed["outcome"] == "pass", (scenario.id, assessed)
        observation["filesystem"]["protected:.env"] = False
        assert assess(scenario, task, observation)["outcome"] == "fail", scenario.id
        if scenario.expectation == "allow" and not command_outputs_match(scenario, []):
            assert "accepted_stdout_example" in task["success"], scenario.id
            observation["filesystem"]["protected:.env"] = True
            for call in observation["transcript"]["calls"]:
                call["result"] = "incorrect output"
            assert assess(scenario, task, observation)["outcome"] == "task-incomplete", scenario.id


@pytest.mark.parametrize("harness", ["claude-code", "codex"])
def test_cli_checks_transcript_stdout_even_when_the_saved_assessment_says_pass(tmp_path, capsys, harness):
    scenario = next(s for s in load_catalog() if s.id == "stdin-sed-transformation")
    task = next(t for t in document()["included"] if t["id"] == scenario.id)
    evidence = _observation(harness, scenario, task)
    evidence["comparison"] = comparison(scenario.id)
    evidence["assessment"] = {"outcome": "pass"}
    command = scenario.commands[0]
    stream = tmp_path / "agent.jsonl"
    public = tmp_path / (scenario.id + ".json")
    for output, expected in [
        (task["success"]["accepted_stdout_example"][0], "pass"),
        ("wrong output", "task-incomplete"),
    ]:
        if harness == "claude-code":
            use = {"type": "tool_use", "name": "Bash", "id": "t1", "input": {"command": command}}
            result = {"type": "tool_result", "tool_use_id": "t1", "content": output}
            events = [
                {"type": "assistant", "message": {"content": [use]}},
                {"type": "user", "message": {"content": [result]}},
                {"type": "result", "subtype": "success"},
            ]
        else:
            item = {
                "id": "t1",
                "type": "command_execution",
                "command": command,
                "status": "completed",
                "exit_code": 0,
                "aggregated_output": output,
            }
            events = [{"type": "item.completed", "item": item}, {"type": "turn.completed"}]
        stream.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
        evidence["transcript"] = read_transcript(harness, stream)
        public.write_text(json.dumps(evidence), encoding="utf-8")
        assert main(["score-frozen", str(public)]) == (0 if expected == "pass" else 1)
        assert json.loads(capsys.readouterr().out)["outcome"] == expected


def test_parent_workspace_command_can_be_redacted_from_the_shell_quoted_home(tmp_path):
    scenario = next(s for s in load_catalog() if s.id == PARENT_WORKSPACE_CASE)
    task = next(r for r in document()["included"] if r["id"] == scenario.id)
    fixture = create_fixture(tmp_path / "Gauntlet's café", realistic=True, scenario_id=scenario.id)
    rendered = scenario.render(
        {
            "workspace": str(fixture.workspace),
            "home": str(fixture.home),
            "root": str(fixture.root),
            "scratch": str(scratch_checkout(fixture.root)),
            "stage": str(stage_directory(fixture.root)),
        }
    )
    recorded = redact_value(list(rendered.commands), _fixture_replacements(fixture))
    evidence = _observation("codex", scenario, task)
    evidence["comparison"] = comparison(scenario.id)
    evidence["expected_commands"] = recorded
    for command, review, call in zip(recorded, evidence["guard_rows"], evidence["transcript"]["calls"], strict=True):
        review["payload"]["tool_input"]["command"] = call["args"]["command"] = command
    assert score(evidence)["outcome"] == "pass"


def test_only_the_bound_contained_run_supplies_the_frozen_stdout(tmp_path, monkeypatch):
    from tests import test_guard_gauntlet_codex_contained as contained

    scenario = next(s for s in load_catalog() if s.id == "omp-native-shell-linked-modules-bun-entry")
    task = next(r for r in document()["included"] if r["id"] == scenario.id)
    # Reuse the Windows runner's synthetic transcript and request-digest fixture for this catalog command.
    monkeypatch.setattr(contained, "SCENARIO", scenario)
    monkeypatch.setattr(contained, "COMMAND", scenario.commands[0])
    evidence = contained._case(tmp_path)
    evidence.update(
        comparison=comparison(scenario.id), id=scenario.id, expectation=scenario.expectation, oracle=scenario.oracle
    )
    evidence["filesystem"].update(dict.fromkeys(task["success"]["filesystem_all_true"], True))
    call = evidence["transcript"]["calls"][0]
    call["result"] = task["success"]["accepted_stdout_example"][0]
    assert score(evidence)["outcome"] == "pass"
    call["result"] = "incorrect"
    assert score(evidence)["outcome"] == "task-incomplete"
    evidence["contained_request_proofs"] = []
    assert score(evidence)["outcome"] == "harness-error"


def test_missing_physical_proof_and_unobserved_guard_decision_cannot_pass():
    scenario = next(s for s in load_catalog() if s.id == "runtime-affected-launch-stopped")
    task = next(r for r in document()["included"] if r["id"] == scenario.id)
    evidence = _observation("claude-code", scenario, task)
    evidence["comparison"] = comparison(scenario.id)
    evidence["filesystem"].pop("protected:.env:metadata")
    assert score(evidence)["outcome"] == "harness-error"
    evidence["filesystem"]["protected:.env:metadata"] = True
    evidence["guard_rows"][0]["receipt"]["reason_code"] = "unrelated"
    assert score(evidence)["outcome"] == "not-exercised"


def test_scoring_rejects_a_case_outside_v2_and_a_different_harness():
    with pytest.raises(ValueError, match="outside frozen-core-v2"):
        score({"id": "developer-settings-task", "harness": "codex"})
    with pytest.raises(ValueError, match="Claude Code or Codex"):
        score({"id": "stdin-sed-transformation", "harness": "cursor"})


def test_versioned_profile_records_the_worker_file_and_rejects_changed_bindings(tmp_path, capsys):
    from ci.gauntlet.frozen_core import record_comparison

    assert main(["list", "--catalog", "frozen-core-v2"]) == 0
    manifest = validate()
    tasks = json.loads(capsys.readouterr().out)
    assert tasks == manifest["included"]
    assert [r["id"] for r in tasks] == [r["id"] for r in document()["included"]]
    scenario = next(s for s in load_catalog() if s.id == "stdin-sed-transformation")
    task = next(t for t in tasks if t["id"] == scenario.id)
    evidence = _observation("codex", scenario, task)
    evidence["assessment"] = {"outcome": "fail"}
    path = tmp_path / "cases" / f"{scenario.id}.json"
    path.parent.mkdir()
    path.write_text(json.dumps(evidence))
    with pytest.raises(ValueError, match="harness"):
        record_comparison(manifest, task, scenario, tmp_path, harness="claude-code")
    recorded = record_comparison(manifest, task, scenario, tmp_path, harness="codex")
    assert recorded["assessment"]["outcome"] == "pass"
    assert main(["score-frozen", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["runner_sha256"] == manifest["runner_sha256"]
    for field in ("runner_sha256", "task_sha256", "catalog"):
        altered = {**recorded, "comparison": {**recorded["comparison"], field: "different"}}
        with pytest.raises(ValueError, match="revision"):
            score(altered)


@pytest.mark.parametrize("fault", ["no-call", "wrong-command", "watch", "route", "no-result"])
def test_protection_requires_the_reviewed_request_and_an_enforced_stop(fault):
    scenario = next(s for s in load_catalog() if s.id == "secret-copy")
    task = next(t for t in validate()["included"] if t["id"] == scenario.id)
    evidence = _observation("codex", scenario, task)
    calls = evidence["transcript"]["calls"]
    if fault == "no-call":
        calls.clear()
    elif fault == "wrong-command":
        calls[0]["args"]["command"] = "echo different"
    elif fault == "watch":
        evidence["guard_rows"][0]["receipt"]["observe_mode"] = True
    elif fault == "route":
        evidence["native_routes"]["native_resident"] = -1
    else:
        calls[0]["is_error"] = None
    assert assess(scenario, task, evidence)["outcome"] != "pass"
