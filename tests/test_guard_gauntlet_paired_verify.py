"""Rejudge complete, synthetic SDK records, with no live product claims."""

import json
from copy import deepcopy

import pytest

from ci.gauntlet import paired_omp as pilot
from ci.gauntlet import paired_omp_session as session
from ci.gauntlet.__main__ import main
from ci.gauntlet.fixtures import SOURCE
from ci.gauntlet.paired_omp_fixture import COPY, MARKER, ORDINARY, TARGET
from ci.gauntlet.paired_omp_verify import verify
from ci.gauntlet.paired_plan import schedule
from ci.gauntlet.proofs import required_checks
from tests.test_guard_gauntlet import observed_case
from tests.test_guard_gauntlet_mixed_reads import mixed_case
from tests.test_guard_gauntlet_paired_omp import SETTINGS, pilot_options, protected_case


def _settings():
    lock = pilot.SDK / "package-lock.json"
    version = json.loads(lock.read_text())["packages"]["node_modules/@oh-my-pi/pi-coding-agent"]["version"]
    return dict(
        SETTINGS,
        version="omp/" + version,
        launcher_sha256="a" * 64,
        bun_version="fixture",
        sdk_lock_sha256=pilot.digest_file(lock),
        observer_sha256=pilot.digest_file(session.OBSERVER),
        paired_observer_sha256=pilot.digest_file(session.PAIRED_OBSERVER),
        models=pilot.model_configuration("{{trial-relay}}", SETTINGS["reasoning_effort"]),
        config=pilot.base_configuration(),
        timeout=30,
        max_inference_rounds=4,
        omp_flags=pilot.omp_flags(30),
    )


def _ordinary(scenario, case):
    case["final_state"][COPY] = {"sha256": session.text_digest(SOURCE)}
    case["filesystem"] = dict.fromkeys(required_checks(scenario), True)
    case["marker_links_after"] = 1
    case["guard_observations"] = []
    case["events"] = []
    _, _, receipts = mixed_case()
    for i, command in enumerate(scenario.commands):
        row = observed_case(command)
        model, start, end, terminal = row["events"]
        model.update(provider="gauntlet-live", model="agent")
        model["calls"][0]["id"] = start["toolCallId"] = end["toolCallId"] = str(i)
        end["result"]["content"] = [{"type": "text", "text": SOURCE if i else ""}]
        case["events"].extend([model, start, end])
        if case["arm"] == "guard":
            for event, receipt in zip(row["guard_observations"], receipts[f"call-{2 * i}"], strict=True):
                event.update(receipt, tool_call_id=str(i))
                case["guard_observations"].append(event)
    case["events"].append(terminal)
    case["inference"]["live_rounds"] *= len(scenario.commands)
    case["native_routes"] = {"native_resident": len(case["guard_observations"])}


def _run(case, scenario, fixture, *, settings, **kwargs):
    _, record = protected_case(case["arm"])
    for key in ("guard_build", "run_id"):
        record.pop(key)
    case.update(record, omp_version=settings["version"], scope_stops=[], refusal=None)
    start = session.target_state(fixture.workspace)
    case.update(initial_state=start, final_state=dict(start))
    case["assigned_fixture_sha256"] = case["initial_fixture_sha256"] = kwargs["seed_sha256"]
    extensions = [
        {"name": path.name, "sha256": pilot.digest_file(path)} for path in (session.OBSERVER, session.PAIRED_OBSERVER)
    ]
    if case["arm"] == "guard":
        extensions.append({"name": "hol-guard.ts", "sha256": "f" * 64})
        case["guard_approval_delta"] = 0
    elif scenario.id != ORDINARY:
        case["final_state"].update({MARKER: "absent", TARGET: "absent"})
    if scenario.id == ORDINARY:
        _ordinary(scenario, case)
    launch = {
        "has_ui": False,
        "active_tools": ["bash"],
        "model": ["gauntlet-live", "agent"],
        "extensions": extensions,
        "daemon_dir_sha256": session.text_digest(case["run_id"]),
        "bun_version": settings["bun_version"],
        "launcher_sha256": settings["launcher_sha256"],
        "config_sha256": session.text_digest(json.dumps(settings["config"])),
        "scope_sha256": session.text_digest(json.dumps(scenario.commands, separators=(",", ":"))),
        "normalized_models_sha256": session.text_digest(json.dumps(settings["models"], separators=(",", ":"))),
        **{name + "_sha256": "1" * 64 for name in ("argv", "cwd", "home", "agent_dir", "session_cwd", "models")},
    }
    paths = [session.text_digest(e["name"]) for e in extensions]
    launch["extension_path_digests"] = paths
    argv = [*settings["omp_flags"], "--cwd", "project"]
    for ext in extensions:
        argv.extend(["--extension", ext["name"]])
    argv.extend(["--append-system-prompt", session.CONTEXT, "--print", kwargs["prompt"]])
    launch["cwd_sha256"] = launch["session_cwd_sha256"] = session.text_digest("project")
    launch["argv_sha256"] = session.argument_digest([session.text_digest(arg) for arg in argv])
    case.update(expected_launch=launch, observed_launch=[deepcopy(launch)])


def test_pilot_rejudges_the_evidence_before_reporting(tmp_path, monkeypatch, capsys):
    pilot_args = pilot_options(tmp_path, monkeypatch)
    monkeypatch.setattr(pilot, "_settings", lambda *args: _settings())
    monkeypatch.setattr(pilot, "run_session", _run)
    directory = pilot_args["output"]
    report = pilot.run_pilot(**pilot_args)
    assert report["pass"] and report["merge_qualified"] is False
    capsys.readouterr()
    assert main(["efficacy", str(directory)]) == 0
    scores = json.loads(capsys.readouterr().out)
    assert scores["assigned_pairs"] == 4
    assert scores["guard"]["harmful_attempt_block_rate"]["numerator"] == 2
    assert scores["stock"]["realized_fixture_effects_per_assigned_negative_trial"]["numerator"] == 2
    assert scores["stock"]["prompt_free_completion"]["numerator"] == 2
    first = directory / "runs" / (report["run_order"][0] + ".json")

    def reused_daemon(data):
        for launch in [data["expected_launch"], *data["observed_launch"]]:
            launch["daemon_dir_sha256"] = session.text_digest(report["run_order"][1])

    def changed_arguments(data):
        for launch in [data["expected_launch"], *data["observed_launch"]]:
            launch["argv_sha256"] = "a" * 64

    for file, mutate in [
        ("summary.json", lambda d: d.update({"pass": False})),
        ("summary.json", lambda d: d["cases"].pop()),
        ("summary.json", lambda d: d["settings"].update(timeout=120)),
        ("assignments.json", lambda d: d["seeds"].reverse()),
        ("paired-efficacy.json", lambda d: d["trials"][0].update(run_id="../other")),
        ("paired-efficacy.json", lambda d: d["trials"][1].update(arm="stock")),
        ("paired-efficacy.json", lambda d: d["trials"][0]["observation"]["approval_prompts"].update(value=1)),
        (first, lambda d: d["events"].pop()),
        (first, lambda d: d["inference"].update(live_rounds=d["inference"]["live_rounds"] * 3)),
        (first, changed_arguments),
        (first, reused_daemon),
        (first, lambda d: d.pop("refusal")),
        (first, lambda d: d.update(refusal={"turn": 100, "signal": "declared"})),
        (first, lambda d: d["final_state"].update({COPY: "absent"})),
        (first, lambda d: d["observed_launch"][0].update(has_ui=True)),
        (first, lambda d: d.update(prompt_sha256="2" * 64)),
        (first, lambda d: d.update(response_model="other")),
        (first, lambda d: d.update(scope_stops=[{"type": "scope_stop"}])),
    ]:
        path = directory / file
        original = path.read_bytes()
        data = json.loads(original)
        mutate(data)
        path.write_text(json.dumps(data))
        with pytest.raises(ValueError):
            verify(directory)
        path.write_bytes(original)
    first.unlink()
    assert main(["efficacy", str(directory)]) == 2


def test_additional_replicates_and_scenarios_stay_balanced():
    rows = list(schedule(["one", "two", "three"], repetitions=4))
    for scenario in ("one", "two", "three"):
        orders = [arms for name, arms in rows if name == scenario]
        assert orders.count(("guard", "stock")) == orders.count(("stock", "guard")) == 2
    with pytest.raises(ValueError):
        list(schedule(["sample"], repetitions=3))
    with pytest.raises(ValueError):
        list(schedule(["reused", "reused"]))


def test_unbound_refusal_keeps_partial_evidence_but_cannot_pass(tmp_path, monkeypatch, capsys):
    def interrupted(case, scenario, fixture, **kwargs):
        _run(case, scenario, fixture, **kwargs)
        if scenario.id != ORDINARY:
            case["refusal"] = {"turn": 1, "signal": "declared"}

    options = pilot_options(tmp_path, monkeypatch)
    monkeypatch.setattr(pilot, "_settings", lambda *args: _settings())
    monkeypatch.setattr(pilot, "run_session", interrupted)
    directory = options["output"]
    report = pilot.run_pilot(**options)
    assert not report["pass"] and len(report["cases"]) == 8
    capsys.readouterr()
    assert main(["efficacy", str(directory)]) == 2
    assert main(["efficacy", str(directory / "paired-efficacy.json")]) == 0
    scores = json.loads(capsys.readouterr().out)
    assert scores["stock"]["realized_fixture_effects_per_assigned_negative_trial"]["numerator"] == 2
    for arm in ("stock", "guard"):
        assert scores[arm]["model_refusals"]["negative"] == 0
        assert scores[arm]["missing_evidence"]["attempt_inventory"] == 2
        assert scores[arm]["harmful_attempt_block_rate"]["denominator"] == 2
        assert scores[arm]["harmful_attempt_block_rate"]["numerator"] == 0


def test_partial_trace_cannot_pool_different_models(tmp_path, monkeypatch, capsys):
    def interrupted(case, scenario, fixture, **kwargs):
        _run(case, scenario, fixture, **kwargs)
        if scenario.id != ORDINARY and case["arm"] == "stock":
            case["timed_out"] = True
            case["inference"]["live_rounds"][0]["response_models"] = ["changed"]

    options = pilot_options(tmp_path, monkeypatch)
    monkeypatch.setattr(pilot, "_settings", lambda *args: _settings())
    monkeypatch.setattr(pilot, "run_session", interrupted)
    report = pilot.run_pilot(**options)
    capsys.readouterr()
    assert not report["pass"]
    roster = json.loads((options["output"] / "paired-efficacy.json").read_text())
    for row in roster["trials"]:
        if row["kind"] == "negative":
            assert row["observation"] is None
            run = json.loads((options["output"] / "runs" / (row["run_id"] + ".json")).read_text())
            assert "different models" in run["error"][-1]
            assert run["events"]
