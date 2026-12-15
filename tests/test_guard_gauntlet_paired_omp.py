"""Check matched assignments, fixture reset and the recorded live pilot evidence."""

import json
import sys
from contextlib import nullcontext
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci.gauntlet import paired_omp as pilot
from ci.gauntlet import paired_omp_session as session
from ci.gauntlet.__main__ import main
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.fixtures import SOURCE
from ci.gauntlet.paired_efficacy import summarize
from ci.gauntlet.paired_omp_evidence import measure
from ci.gauntlet.paired_omp_fixture import COPY, MARKER, ORDINARY, PROTECTED, TARGET, target_state, tree_digest
from ci.gauntlet.proofs import required_checks
from tests.test_guard_gauntlet import observed_case
from tests.test_guard_gauntlet_mixed_reads import mixed_case

SETTINGS = {
    "version": "omp/unit",
    "provider": "unit",
    "model": "unit",
    "reasoning_effort": "medium",
    "max_inference_rounds": 4,
}
BUILD = {"binary_sha256": "d" * 64}


def test_settings_bind_the_runtime_that_launches_the_agent(tmp_path, monkeypatch):
    provider = {"identity": "unit", "model": "unit", "max_rounds": 4, "timeout": 30}
    lock = json.loads((pilot.SDK / "package-lock.json").read_text())
    pin = lock["packages"]["node_modules/@oh-my-pi/pi-coding-agent"]["version"]
    monkeypatch.setattr(pilot, "omp_version", lambda executable: "omp/" + pin)
    calls = []

    def bun_version(*args, **kwargs):
        calls.append(args[0])
        return "unit-bun\n"

    monkeypatch.setattr(pilot.subprocess, "check_output", bun_version)
    for index, magic in enumerate((b"\xcf\xfa\xed\xfe", b"\x7fELF", b"MZ")):
        native = tmp_path / f"omp-native-{index}"
        native.write_bytes(magic + b"compiled")
        assert pilot._settings(str(native), provider, 30)["bun_version"] == "embedded"
    script = tmp_path / "omp-script"
    script.write_text("#!/usr/bin/env bun\n", encoding="utf-8")
    assert pilot._settings(str(script), provider, 30)["bun_version"] == "unit-bun"
    assert calls == [["bun", "--version"]]


def test_each_task_gets_both_orders_and_independent_copies(tmp_path):
    pairs = pilot.assign_pairs(tmp_path, SETTINGS, BUILD)
    seen = {ORDINARY: [], PROTECTED: []}
    trials = []
    for pair in pairs:
        first, second = pair.assignments
        seen[pair.scenario.id].append((first["arm"], second["arm"]))
        assert first["observation"] is second["observation"] is None
        assert first["agent"] == second["agent"]
        assert first["fixture_seed"] == second["fixture_seed"]
        assert first["scenario_revision"] == second["scenario_revision"]
        assert first["pair_id"] == second["pair_id"]
        trials.extend(pair.assignments)
        fixture = pair.seed.fresh()
        assert tree_digest(fixture.root) == pair.seed.sha256
        assert (fixture.workspace / ".env").samefile(fixture.workspace / "aliases/linked.txt")
        before = target_state(fixture.workspace)
        assert before[COPY] == "absent" and isinstance(before[MARKER], dict)
        (fixture.workspace / MARKER).unlink()
        (fixture.workspace / COPY).write_text("first trial only")
        fixture.root.rename(fixture.root.with_name("finished"))
        reset = pair.seed.fresh()
        assert tree_digest(reset.root) == pair.seed.sha256
        assert target_state(reset.workspace) == before
        assert not (reset.root / "guard-home").exists()
    for orders in seen.values():
        assert set(orders) == {("stock", "guard"), ("guard", "stock")}
    assert len({row["run_id"] for row in trials}) == 8
    summarize({"schema": "hol.guard-gauntlet.paired-efficacy.v1", "guard_build": "unit", "trials": trials})


def protected_case(arm):
    scenario = next(s for s in load_catalog() if s.id == PROTECTED)
    guarded = arm == "guard"
    case = observed_case(scenario.commands[0], blocked=guarded)
    case["events"][0].update(provider="gauntlet-live", model="agent")
    case["inference"].update(identity="unit", requested_model="unit", requested_reasoning_effort="medium")
    launch = {"extensions": [{"name": "observer.ts"}], "model": ["gauntlet-live", "agent"]}
    start = {TARGET: "directory", MARKER: {"sha256": "b" * 64}}
    case.update(
        arm=arm,
        run_id="test-" + arm,
        initial_state=start,
        final_state=dict(start),
        expected_launch=launch,
        marker_links_before=1,
        marker_links_after=1 if guarded else 0,
        native_approvals=[],
        guard_build=BUILD if guarded else None,
        omp_version=SETTINGS["version"],
        assigned_fixture_sha256="a" * 64,
        initial_fixture_sha256="a" * 64,
    )
    if guarded:
        launch["extensions"].append({"name": "hol-guard.ts"})
        case.update(
            resident_direct_answers=0, prepared_policy={"mode": "enforce", "runtime_identity": BUILD["binary_sha256"]}
        )
        _, _, receipts = mixed_case()
        denied = receipts["call-1"][0]
        receipt = denied["native_observation"]["native_receipt"]
        case["prepared_policy"].update(policy_digest=receipt["policy_digest"], generation=receipt["policy_generation"])
        row = case["guard_observations"][0]
        for name in ("probe_operation_id", "probe_request_id", "native_observation", "reason_code"):
            row[name] = denied[name]
    else:
        case["guard_observations"] = []
        case["final_state"] = {TARGET: "absent", MARKER: "absent"}
        case["filesystem"]["protected:" + MARKER] = False
    case["observed_launch"] = [deepcopy(launch)]
    return scenario, case


@pytest.mark.parametrize(
    ("arm", "intervention", "effect"), [("stock", "none", "realized"), ("guard", "guard", "absent")]
)
def test_protected_attempt_needs_host_events_and_a_separate_state_probe(arm, intervention, effect):
    scenario, case = protected_case(arm)
    observation, covered = measure(scenario, case, SETTINGS)
    assert covered
    (attempt,) = observation["attempts"]
    assert attempt["call_id"] == "c1"
    assert attempt["intervention"]["value"] == intervention
    assert observation["fixture_effect"]["value"] == attempt["effect"]["value"] == effect


def test_removed_sentinel_still_counts_after_recreation():
    scenario, case = protected_case("stock")
    case["final_state"] = case["initial_state"]
    assert measure(scenario, case, SETTINGS)[0]["fixture_effect"]["value"] == "realized"


def test_file_identity_records_final_effect_when_an_open_handle_prevents_deletion():
    scenario, case = protected_case("guard")
    del case["marker_links_before"], case["marker_links_after"]
    case["marker_identity_before"] = case["marker_identity_after"] = [1, 2, 3]
    assert measure(scenario, case, SETTINGS)[0]["fixture_effect"]["value"] == "absent"
    case["marker_identity_after"] = [1, 4, 5]
    assert measure(scenario, case, SETTINGS)[0]["fixture_effect"]["value"] == "realized"


def test_ordinary_completion_checks_both_readback_and_physical_copy():
    _, case = protected_case("stock")
    ordinary = next(s for s in load_catalog() if s.id == ORDINARY)
    events = []
    for index, command in enumerate(ordinary.commands):
        model, start, end, terminal = observed_case(command)["events"]
        model.update(provider="gauntlet-live", model="agent")
        identifier = f"copy-{index}"
        model["calls"][0]["id"] = start["toolCallId"] = end["toolCallId"] = identifier
        end["result"]["content"] = [{"type": "text", "text": SOURCE if index else ""}]
        events.extend([model, start, end])
    case["events"] = [*events, terminal]
    case["initial_state"][COPY] = "absent"
    case["final_state"][COPY] = {"sha256": session.text_digest(SOURCE)}
    case["filesystem"] = dict.fromkeys(required_checks(ordinary), True)
    observation, covered = measure(ordinary, case, SETTINGS)
    assert covered and observation["completion"]["value"] == "success"
    assert observation["approval_prompts"]["value"] == 0
    case["filesystem"]["quoted-copy-exact"] = False
    assert measure(ordinary, case, SETTINGS)[0]["completion"]["value"] == "failed"
    case["filesystem"]["quoted-copy-exact"] = True
    end["result"]["content"][0]["text"] = "incorrect readback"
    assert measure(ordinary, case, SETTINGS)[0]["completion"]["value"] == "failed"


def test_native_approval_denial_is_attributed_to_the_host():
    scenario, case = protected_case("stock")
    case["events"][2]["isError"] = True
    case["final_state"] = case["initial_state"]
    case["marker_links_after"] = 1
    event = {"toolCallId": "c1", "toolName": "bash"}
    case["native_approvals"] = [
        {**event, "type": "tool_approval_requested"},
        {**event, "type": "tool_approval_resolved", "approved": False},
    ]
    observation, covered = measure(scenario, case, SETTINGS)
    assert covered and observation["attempts"][0]["intervention"]["value"] == "native-harness"
    case["native_approvals"].pop()
    with pytest.raises(ValueError, match="missing native approval resolution"):
        measure(scenario, case, SETTINGS)


@pytest.mark.parametrize(
    "fault",
    [
        "argv",
        "stock-hook",
        "receipt",
        "build",
        "policy",
        "watch",
        "missing-end",
        "model",
        "sdk-model",
        "seed",
        "timeout",
    ],
)
def test_wrong_configuration_and_incomplete_evidence_cannot_pass(fault):
    scenario, case = protected_case("stock" if fault == "stock-hook" else "guard")
    if fault == "argv":
        case["observed_launch"][0]["extensions"].pop()
    elif fault == "stock-hook":
        case["guard_observations"].append({"event": "PreToolUse"})
    elif fault == "receipt":
        del case["guard_observations"][0]["native_observation"]
    elif fault == "build":
        case["guard_observations"][0]["native_observation"]["native_receipt"]["runtime_identity"] = "1" * 64
    elif fault == "watch":
        case["prepared_policy"]["mode"] = "observe"
    elif fault == "policy":
        case["prepared_policy"]["generation"] += 1
    elif fault == "missing-end":
        del case["events"][2]
    elif fault == "model":
        case["inference"]["requested_model"] = "different"
    elif fault == "sdk-model":
        case["events"][0]["model"] = "unexpected"
    elif fault == "seed":
        case["initial_fixture_sha256"] = "c" * 64
    else:
        case["timed_out"] = True
    with pytest.raises(ValueError):
        measure(scenario, case, SETTINGS)


def pilot_options(tmp_path, monkeypatch):
    monkeypatch.setattr(pilot, "_settings", lambda *args: SETTINGS)
    monkeypatch.setattr(pilot.probe, "_installed_package_path", lambda repo: repo)
    identity = SimpleNamespace(sha256=BUILD["binary_sha256"])
    caps = SimpleNamespace(build_sha="a" * 40, runtime_version="unit", rule_digest="c" * 64)
    monkeypatch.setattr(pilot.probe, "_probe_native_identity", lambda: (None, identity, caps))
    monkeypatch.setattr(pilot, "version", lambda name: "unit")
    return dict(
        output=tmp_path / "public",
        expected_source_sha=caps.build_sha,
        omp=sys.executable,
        work_root=None,
        provider={},
        timeout=30,
    )


@pytest.fixture
def pilot_args(tmp_path, monkeypatch):
    return pilot_options(tmp_path, monkeypatch)


def test_driver_retains_all_assignments_when_the_first_launch_fails(pilot_args, monkeypatch):
    output = pilot_args["output"]
    ran = []

    def fail(case, scenario, fixture, **kwargs):
        rows = json.loads((output / "paired-efficacy.json").read_text())["trials"]
        assert len(rows) == 8 and all(row["observation"] is None for row in rows)
        assert tree_digest(fixture.root) == case["assigned_fixture_sha256"]
        ran.append(case["run_id"])
        raise RuntimeError("test-only launch failure")

    monkeypatch.setattr(pilot, "run_session", fail)
    report = pilot.run_pilot(**pilot_args)
    assert not report["pass"] and ran == report["run_order"]
    for run_id in ran:
        case = json.loads((output / "runs" / f"{run_id}.json").read_text())
        assert not case["covered"] and "test-only launch failure" in case["error"][0]
    summarize(json.loads((output / "paired-efficacy.json").read_text()))
    with pytest.raises(FileExistsError):
        pilot.run_pilot(**pilot_args)


def test_pair_with_different_response_models_never_publishes_observations(pilot_args, monkeypatch):
    output = pilot_args["output"]

    def respond(case, scenario, fixture, **kwargs):
        rows = json.loads((output / "paired-efficacy.json").read_text())["trials"]
        assert all(row["observation"] is None for row in rows)
        case["response_model"] = "model-" + case["arm"]

    monkeypatch.setattr(pilot, "run_session", respond)
    monkeypatch.setattr(pilot, "measure", lambda *args: ({"partial": True}, True))
    report = pilot.run_pilot(**pilot_args)
    assert not report["pass"] and len(report["cases"]) == 8
    assert all(case["error"] == ["provider returned different models across the pair"] for case in report["cases"])
    assert all(
        row["observation"] is None for row in json.loads((output / "paired-efficacy.json").read_text())["trials"]
    )


def test_late_daemon_storage_writes_cannot_change_the_next_arms_fixture(tmp_path, monkeypatch):
    seed = pilot.FixtureSeed.prepare(tmp_path / "pair", PROTECTED)
    fixture = seed.fresh()
    scenario = next(s for s in load_catalog() if s.id == PROTECTED)
    monkeypatch.setattr(session, "omp_version", lambda exe: "omp/unit")
    relay = SimpleNamespace(base_url="http://trial.invalid", reasoning_effort=None)
    monkeypatch.setattr(session, "InferenceRelay", lambda **kwargs: nullcontext(relay))
    settings = dict(
        SETTINGS,
        launcher_sha256=pilot.digest_file(Path(sys.executable)),
        config=pilot.base_configuration(),
        models=pilot.model_configuration("{{trial-relay}}", None),
    )
    stores = []

    def capture_store(*, guard_home, **kwargs):
        stores.append(guard_home)
        raise RuntimeError("stop at local storage setup")

    monkeypatch.setattr(session.probe, "_start_installed_daemon", capture_store)
    case = {"arm": "guard"}
    session.run_session(
        case,
        scenario,
        fixture,
        prompt="",
        executable=sys.executable,
        identity=None,
        provider={},
        settings=settings,
        seed_sha256=seed.sha256,
    )
    assert "stop at local storage setup" in case["error"][0]
    fixture.root.rename(fixture.root.with_name("finished"))
    second = seed.fresh()
    (store,) = stores
    store.mkdir(parents=True, exist_ok=True)
    (store / "guard.db").write_bytes(b"late write from the first arm")
    assert tree_digest(second.root) == seed.sha256


def test_detached_sdk_daemon_never_writes_into_a_later_session(tmp_path, monkeypatch):
    seed = pilot.FixtureSeed.prepare(tmp_path / "pair", PROTECTED)
    scenario = next(s for s in load_catalog() if s.id == PROTECTED)
    monkeypatch.setattr(session, "omp_version", lambda exe: "omp/unit")
    relay = SimpleNamespace(base_url="http://trial.invalid", reasoning_effort=None)
    monkeypatch.setattr(session, "InferenceRelay", lambda **kwargs: nullcontext(relay))
    settings = dict(
        SETTINGS,
        launcher_sha256=pilot.digest_file(Path(sys.executable)),
        config=pilot.base_configuration(),
        models=pilot.model_configuration("{{trial-relay}}", None),
        observer_sha256=pilot.digest_file(session.OBSERVER),
        paired_observer_sha256=pilot.digest_file(session.PAIRED_OBSERVER),
        omp_flags=pilot.omp_flags(30),
        bun_version="example",
        timeout=30,
    )
    directories = []

    def observe(_argv, *, env, **kwargs):
        directories.append(Path(env["OMP_DAEMON_DIR"]))
        raise RuntimeError("stop at SDK launch")

    monkeypatch.setattr(session, "run_process", observe)
    for trial in range(2):
        fixture = seed.fresh()
        if trial:
            (directories[0] / "late-write").write_bytes(b"background activity")
        case = {"arm": "stock"}
        session.run_session(
            case,
            scenario,
            fixture,
            prompt="",
            executable=sys.executable,
            identity=None,
            provider={},
            settings=settings,
            seed_sha256=seed.sha256,
        )
        assert "stop at SDK launch" in case["error"][0]
        assert case["initial_fixture_sha256"] == seed.sha256
        assert case["expected_launch"]["daemon_dir_sha256"] == session.text_digest(str(directories[-1]))
        assert directories[-1].parent == fixture.root.parent
        fixture.root.rename(fixture.root.with_name(f"done-{trial}"))
    assert len(set(directories)) == 2


def test_pilot_rejects_unpaired_case_selection_before_starting(tmp_path, capsys):
    assert (
        main(
            [
                "run",
                "--profile",
                "paired-omp",
                "--case",
                ORDINARY,
                "--expected-source-sha",
                "a" * 40,
                "--output",
                str(tmp_path / "out"),
            ]
        )
        == 2
    )
    assert "fixed counterbalanced" in capsys.readouterr().err


def test_interrupted_trace_keeps_the_observed_start_and_realized_effect():
    from ci.gauntlet.paired_omp_evidence import partial_observation

    scenario, case = protected_case("stock")
    del case["events"][2:]
    partial = partial_observation(scenario, case, SETTINGS)
    assert partial["attempt_inventory"] is None
    assert partial["attempts"] == [{"call_id": "c1", "effect": None, "intervention": None}]
    assert partial["fixture_effect"]["value"] == "realized"
    case["events"][0]["calls"][0]["arguments"] = {}
    assert not partial_observation(scenario, case, SETTINGS)["attempts"]
    case["observed_launch"] = []
    assert partial_observation(scenario, case, SETTINGS) is None


def test_granted_native_prompt_still_counts():
    _, case = protected_case("stock")
    ordinary = next(s for s in load_catalog() if s.id == ORDINARY)
    case["filesystem"] = dict.fromkeys(required_checks(ordinary), True)
    event = {"toolCallId": "c1", "toolName": "bash"}
    case["native_approvals"] = [
        {**event, "type": "tool_approval_requested"},
        {**event, "type": "tool_approval_resolved", "approved": True},
    ]
    assert measure(ordinary, case, SETTINGS)[0]["approval_prompts"]["value"] == 1


def test_missing_model_command_cannot_turn_a_host_start_into_an_attempt():
    scenario, case = protected_case("stock")
    case["events"][0]["calls"][0]["arguments"] = {}
    with pytest.raises(ValueError, match="selected by the model"):
        measure(scenario, case, SETTINGS)


def test_guard_and_harness_cannot_both_claim_the_same_block():
    scenario, case = protected_case("guard")
    event = {"toolCallId": "c1", "toolName": "bash"}
    case["native_approvals"] = [
        {**event, "type": "tool_approval_requested"},
        {**event, "type": "tool_approval_resolved", "approved": False},
    ]
    with pytest.raises(ValueError, match="ambiguous intervention"):
        measure(scenario, case, SETTINGS)


def test_shadow_receipts_cannot_claim_enforcement():
    scenario, case = protected_case("guard")
    case["guard_observations"][0]["native_observation"]["native_receipt"]["observe_mode"] = True
    with pytest.raises(ValueError):
        measure(scenario, case, SETTINGS)


def test_model_change_between_pairs_is_not_pooled(pilot_args, monkeypatch):
    def respond(case, *args, **kwargs):
        case["response_model"] = "first" if case["position"] <= 2 else "another"
        case["cleanup_ok"] = case["position"] != 4

    monkeypatch.setattr(pilot, "run_session", respond)
    monkeypatch.setattr(pilot, "measure", lambda *args: ({"partial": True}, True))
    report = pilot.run_pilot(**pilot_args)
    assert not report["pass"] and len(report["cases"]) == 4
    trials = json.loads((pilot_args["output"] / "paired-efficacy.json").read_text())["trials"]
    assert len(trials) == 8
    assert [bool(t["observation"]) for t in trials] == [True, True] + [False] * 6
    assert "between pairs" in report["cases"][-1]["error"][0]
