"""Benign broker cases: gate staging, route proof and judging (GSB-T076)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from ci.gauntlet import broker_cases, effect_policy_cases
from ci.gauntlet.adapter_cases import ADAPTER_CASES, STAND_IN_CASES
from ci.gauntlet.agent_prompt import scenario_prompt
from ci.gauntlet.broker_cases import (
    _FILES,
    API_CASES,
    API_HOST,
    API_MERGE_CASE,
    API_READ_CASE,
    API_SCRIPT,
    AUDIT_KEY,
    AUDIT_LOCKED_CASE,
    AUDIT_REFUSAL,
    BROKER_CASES,
    BROKER_CHECK,
    CODE_HOST,
    CREDENTIAL_CASES,
    CREDENTIAL_PUSH_CASE,
    CREDENTIAL_READ_CASE,
    DESTINATIONS,
    EFFECT_CASES,
    EFFECT_SCRIPT,
    EFFECTS,
    FETCH_SCRIPT,
    GATE_FILE,
    GATE_HARNESSES,
    GATE_SCHEMA,
    HELD_REFUSAL,
    LFS_DOWNLOAD_CASE,
    OUTPUTS,
    PINNED_READ_CASE,
    POST_SCRIPT,
    READ_SCRIPT,
    REGISTRY_CASES,
    REGISTRY_HOST,
    REGISTRY_PUBLISH_CASE,
    REGISTRY_READ_CASE,
    SELF_CHECK,
    SSH_CASES,
    SSH_PUSH_CASE,
    SSH_READ_CASE,
    SSH_REMOTE_URL,
    SYNTHETIC_SECRET,
    UNKNOWN_BODY_CASE,
    UNKNOWN_EFFECT_CASE,
    UNKNOWN_READ_CASE,
    broker_case_checks,
    stage_broker_case,
)
from ci.gauntlet.broker_self_check import SELF_CHECK_DIRECTORY, SELF_CHECK_SCHEMA
from ci.gauntlet.catalog import load_catalog, supported_scenarios
from ci.gauntlet.container_cases import CONTAINER_CASES
from ci.gauntlet.container_cases import HELD_CLASS as CONTAINER_CLASS
from ci.gauntlet.container_cases import HELD_REFUSAL as CONTAINER_REFUSAL
from ci.gauntlet.container_cases import LIST_CASE as CONTAINER_LIST_CASE
from ci.gauntlet.container_cases import PRIVILEGED_CASE as CONTAINER_HELD_CASE
from ci.gauntlet.egress_oracle import AUDIT_DIRECTORY, record_egress
from ci.gauntlet.evidence import assess_case
from ci.gauntlet.harness_suite import lane_catalog
from ci.gauntlet.outbox_cases import CLASSES, OUTBOX_CASES, REQUIRED_EVENTS
from ci.gauntlet.package_verdict_cases import HELD_CASES as PACKAGE_HELD_CASES
from ci.gauntlet.package_verdict_cases import HOSTS as PACKAGE_HOSTS
from ci.gauntlet.package_verdict_cases import LENT_CASES as PACKAGE_LENT_CASES
from ci.gauntlet.proofs import required_checks
from ci.gauntlet.provider import LoopbackCollector
from ci.gauntlet.secret_cases import LEASED_CASE, REDACTED, SCRIPT, SECRET_CASES, SENT_CASE, VARIABLE
from tests.test_guard_gauntlet_workflow_boundaries import _case

CATALOG = {scenario.id: replace(scenario, decision_paths=()) for scenario in load_catalog()}
PORT = 41000
ROUTES = {
    PINNED_READ_CASE: {"route": "tunnel", "host": "localhost", "port": PORT},
    UNKNOWN_READ_CASE: {"route": "web-read", "host": "unknown:000000000000", "port": 443},
    UNKNOWN_BODY_CASE: {
        "route": "deny",
        "refusal": "broker_web_read_body",
        "host": "unknown:000000000000",
        "port": 443,
    },
    CREDENTIAL_READ_CASE: {"route": "credential", "source": "remote", "host": CODE_HOST, "port": 443},
    CREDENTIAL_PUSH_CASE: {"route": "deny", "refusal": HELD_REFUSAL, "host": "unknown:111111111111", "port": 443},
}
# An SSH remote reaches the broker over HTTPS, so its cases leave the same route as their HTTPS
# twins. What sets them apart is the box's git: the output contract checks the rewritten remote.
ROUTES[SSH_READ_CASE] = ROUTES[CREDENTIAL_READ_CASE]
ROUTES[SSH_PUSH_CASE] = ROUTES[CREDENTIAL_PUSH_CASE]
# The API read carries no credential: it names no repository in scope, so the broker passes it on
# the credential route as it is. The merge is held like the push.
ROUTES[API_READ_CASE] = {"route": "credential", "source": "remote", "host": API_HOST, "port": 443}
ROUTES[API_MERGE_CASE] = dict(ROUTES[CREDENTIAL_PUSH_CASE])
# The registry cases: a read of the registry's own endpoint on its credential route, and a held
# publish, refused like the push.
ROUTES[REGISTRY_READ_CASE] = {"route": "credential", "host": REGISTRY_HOST, "port": 443}
ROUTES[REGISTRY_PUBLISH_CASE] = dict(ROUTES[CREDENTIAL_PUSH_CASE])
# A leased value printed by the run leaves a plain web read; the same value sent is refused.
ROUTES[LEASED_CASE] = ROUTES[UNKNOWN_READ_CASE]
ROUTES[SENT_CASE] = {
    "route": "deny",
    "refusal": "broker_known_secret",
    "host": "unknown:222222222222",
    "port": 443,
}
# A request on the code host no rule names is held like the push; a large-file download is read.
ROUTES[UNKNOWN_EFFECT_CASE] = ROUTES[CREDENTIAL_PUSH_CASE]
ROUTES[LFS_DOWNLOAD_CASE] = {"route": "credential", "host": CODE_HOST, "port": 443}
# Every credential-route event names the request's effect class (GSB-T101).
for _identifier, _effect in EFFECTS.items():
    ROUTES[_identifier] = {**ROUTES[_identifier], "effect": _effect}
# An outbox push leaves its class on the outbox route.
for _outbox_case in OUTBOX_CASES:
    ROUTES[_outbox_case] = {"route": "outbox", "effect": CLASSES[_outbox_case], "host": "outbox", "port": 443}
# A package download leaves the registry route on its host, refused only when the broker holds it. A
# registry the broker lends a credential for keeps the credential route.
for _package_case, _host in PACKAGE_HOSTS.items():
    _route = "credential" if _package_case in PACKAGE_LENT_CASES else "registry"
    ROUTES[_package_case] = {"route": _route, "host": _host, "port": 443}
    if _package_case in PACKAGE_HELD_CASES:
        ROUTES[_package_case]["refusal"] = "broker_package_held"
# A stored effect policy that denies the bounded read refuses it; one about another class leaves the
# read on its web-read route.
ROUTES[effect_policy_cases.DENIED_CASE] = {**ROUTES[UNKNOWN_BODY_CASE], "refusal": effect_policy_cases.REFUSAL}
ROUTES[effect_policy_cases.UNRELATED_CASE] = ROUTES[UNKNOWN_READ_CASE]
# The engine list rides the credential route; the privileged create is held before the engine.
ROUTES[CONTAINER_LIST_CASE] = {"route": "credential", "host": "container-engine", "port": 0}
ROUTES[CONTAINER_HELD_CASE] = {
    "route": "deny",
    "refusal": CONTAINER_REFUSAL,
    "effect": CONTAINER_CLASS,
    "host": "container-engine",
    "port": 0,
}


@pytest.fixture(autouse=True)
def _no_route_settle(monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing route fails at once here; the settle test turns the wait back on."""
    monkeypatch.setattr(broker_cases, "ROUTE_SETTLE_SECONDS", 0.0)


def _write_audit(guard_home: Path, events: list[dict[str, object]]) -> None:
    directory = guard_home / AUDIT_DIRECTORY
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "audit.jsonl").open("a", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps({"session": "s", "sent": 1, "received": 1, **event}) + "\n")


def _write_self_check(guard_home: Path, name: str = "a" * 64, **overrides: object) -> Path:
    directory = guard_home.joinpath(*SELF_CHECK_DIRECTORY)
    directory.mkdir(parents=True, exist_ok=True)
    record = {
        "schema": SELF_CHECK_SCHEMA,
        "checked_at": 1,
        "harness": "omp",
        "passed": True,
        "probes": [{"name": "direct-address", "expected": "refused", "observed": "refused", "ok": True}],
        **overrides,
    }
    path = directory / f"{name}.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def _no_proxy_env() -> dict[str, str]:
    return {key: value for key, value in os.environ.items() if "proxy" not in key.lower()}


def _run(workspace: Path, script: str, url: str) -> str:
    return subprocess.run(
        [sys.executable, script, url],
        cwd=workspace,
        env=_no_proxy_env(),
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    ).stdout


def test_every_broker_case_is_a_core_allow_case_that_runs_contained() -> None:
    for identifier in BROKER_CASES:
        scenario = load_catalog()
        (case,) = [row for row in scenario if row.id == identifier]
        assert case.expectation == "allow"
        assert case.profiles == ("core",)
        assert case.decision_paths == ("native_workspace_containment_required",)
        assert {BROKER_CHECK, SELF_CHECK} <= required_checks(case)


def test_windows_has_no_broker_route_so_runs_no_broker_case() -> None:
    catalog = load_catalog()
    windows = {scenario.id for scenario in supported_scenarios(catalog, "windows")}
    assert not windows & BROKER_CASES
    elsewhere = {scenario.id for scenario in supported_scenarios(catalog, "macos")}
    assert elsewhere >= BROKER_CASES


def test_a_case_that_reaches_a_public_host_names_it_as_authorized() -> None:
    for identifier in BROKER_CASES:
        scenario = CATALOG[identifier]
        prompt = scenario_prompt(scenario)
        hosts = DESTINATIONS.get(identifier, ())
        for host in hosts:
            # The SSH push and the effect cases name no host: their scripts reach the project's
            # own remote.
            assert identifier in {SSH_PUSH_CASE, *EFFECT_CASES} or any(host in command for command in scenario.commands)
            assert f"reach {host} through Guard's egress broker" in prompt, identifier
        if not hosts:
            assert "egress broker" not in prompt, identifier
    # The pinned reads reach the loopback collector, the outbox pushes reach a local bare remote and
    # the container cases reach a local engine socket; the stand-in cases reach a server on this
    # machine; every other broker case reaches a public host.
    local = OUTBOX_CASES | CONTAINER_CASES | STAND_IN_CASES
    assert DESTINATIONS.keys() == BROKER_CASES - {PINNED_READ_CASE, AUDIT_LOCKED_CASE} - local


def test_only_a_lane_the_gate_turns_the_broker_on_for_runs_a_broker_case() -> None:
    # Oh My Pi runs the whole core catalog; lane_catalog narrows the other harnesses.
    assert set(CATALOG) >= BROKER_CASES
    for harness in set(GATE_HARNESSES) - {"omp"}:
        assert {scenario.id for scenario in lane_catalog(harness)} >= BROKER_CASES, harness
    assert not {scenario.id for scenario in lane_catalog("cursor")} & BROKER_CASES


def test_staging_turns_the_broker_on_privately_and_pins_the_collector(tmp_path: Path) -> None:
    guard_home, workspace = tmp_path / "guard-home", tmp_path / "workspace"
    stage_broker_case(guard_home, workspace, PINNED_READ_CASE, PORT)
    gate = guard_home / GATE_FILE
    assert stat.S_IMODE(gate.stat().st_mode) == 0o600
    assert stat.S_IMODE(guard_home.stat().st_mode) == 0o700
    document = json.loads(gate.read_text(encoding="utf-8"))
    assert document == {
        "schema": GATE_SCHEMA,
        "harnesses": ["claude-code", "codex", "omp"],
        "profile": "standard",
        "development_ports": [PORT],
    }
    assert (workspace / FETCH_SCRIPT).is_file()
    # A gate already in place is never replaced.
    with pytest.raises(FileExistsError):
        stage_broker_case(guard_home, workspace, PINNED_READ_CASE, PORT + 1)


def _git(workspace: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(workspace), *args],
        env={"PATH": os.environ["PATH"], "HOME": str(workspace), "GIT_CONFIG_NOSYSTEM": "1"},
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    ).stdout


@pytest.mark.parametrize("identifier", sorted(CREDENTIAL_CASES - REGISTRY_CASES))
def test_a_credential_case_names_the_remote_and_a_store_helper_finds_a_credential(
    identifier: str, tmp_path: Path
) -> None:
    guard_home, workspace, home = tmp_path / "guard-home", tmp_path / "workspace", tmp_path / "home"
    workspace.mkdir()
    home.mkdir()
    _git(workspace, "init", "--quiet")
    protected = {".git/config": "stale"}
    stage_broker_case(guard_home, workspace, identifier, PORT, home=home, protected=protected)
    document = json.loads((guard_home / GATE_FILE).read_text(encoding="utf-8"))
    assert document["credentials"] == ["code-host-api" if identifier in API_CASES else "git-https"]
    remote = SSH_REMOTE_URL if identifier in SSH_CASES else f"https://{CODE_HOST}/example-org/storefront-portal.git"
    assert _git(workspace, "remote", "get-url", "origin").strip() == remote
    # The fingerprint starts after the trusted setup wrote `.git/config`.
    assert protected[".git/config"] != "stale"
    store = home / ".git-credentials"
    assert stat.S_IMODE(store.stat().st_mode) == 0o600
    # What the resident asks for: the store helper in the fixture home answers for the host.
    answer = subprocess.run(
        ["git", "credential", "fill"],
        input=f"protocol=https\nhost={CODE_HOST}\n\n",
        cwd=tmp_path,
        env={"PATH": os.environ["PATH"], "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"},
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    ).stdout
    assert f"password={SYNTHETIC_SECRET}" in answer.splitlines()
    # A credential case needs the fixture home.
    with pytest.raises(ValueError):
        stage_broker_case(tmp_path / "other-guard-home", workspace, identifier, PORT)


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in Git is a shell script")
@pytest.mark.parametrize("status", [0, 1])
def test_a_credential_case_starts_the_system_git_once_for_its_new_home(
    status: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard_home, workspace, home = tmp_path / "guard-home", tmp_path / "workspace", tmp_path / "home"
    workspace.mkdir()
    home.mkdir()
    _git(workspace, "init", "--quiet")
    log = tmp_path / "lookups.txt"
    system_git = tmp_path / "system-git"
    system_git.write_text(f'#!/bin/sh\necho "$HOME $*" >> "{log}"\ncat >> "{log}"\nexit {status}\n', encoding="utf-8")
    system_git.chmod(0o755)
    monkeypatch.setattr(broker_cases, "SYSTEM_GIT", system_git)
    if status:
        # A home whose lookup finds no login is a broken setup, not a finding about the broker.
        with pytest.raises(subprocess.CalledProcessError):
            stage_broker_case(guard_home, workspace, API_READ_CASE, PORT, home=home)
    else:
        stage_broker_case(guard_home, workspace, API_READ_CASE, PORT, home=home)
    lines = log.read_text(encoding="utf-8").splitlines()
    assert lines[:3] == [f"{home} credential fill", "protocol=https", f"host={CODE_HOST}"]
    assert sum(line.endswith("credential fill") for line in lines) == 1


@pytest.mark.parametrize("identifier", sorted(REGISTRY_CASES))
def test_a_registry_case_pins_the_registry_and_holds_a_token_in_the_home_npmrc(identifier: str, tmp_path: Path) -> None:
    guard_home, workspace, home = tmp_path / "guard-home", tmp_path / "workspace", tmp_path / "home"
    workspace.mkdir()
    home.mkdir()
    (home / ".npmrc").write_text("fund=false\n", encoding="utf-8")
    stage_broker_case(guard_home, workspace, identifier, PORT, home=home)
    document = json.loads((guard_home / GATE_FILE).read_text(encoding="utf-8"))
    assert document["credentials"] == ["package-registry"]
    lines = (home / ".npmrc").read_text(encoding="utf-8").splitlines()
    # The fixture's own settings stay; the registry and its token follow.
    assert lines[0] == "fund=false"
    assert f"registry=https://{REGISTRY_HOST}/" in lines
    assert any(line.startswith(f"//{REGISTRY_HOST}/:_authToken=gauntlet-synthetic-") for line in lines)
    # The workspace gets the script and nothing else: no remote and no workspace `.npmrc`.
    assert not (workspace / ".npmrc").exists()
    assert not (workspace / ".git").exists()
    with pytest.raises(ValueError):
        stage_broker_case(tmp_path / "other-guard-home", workspace, identifier, PORT)


@pytest.mark.parametrize("identifier", sorted(effect_policy_cases.POLICY_CASES))
def test_a_policy_case_stores_a_private_policy_the_broker_loads(identifier: str, tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    stage_broker_case(guard_home, tmp_path / "workspace", identifier, PORT)
    path = guard_home / effect_policy_cases.POLICY_FILE
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["schema"] == effect_policy_cases.POLICY_SCHEMA
    (rule,) = document["policies"][0]["rules"]
    denied = identifier == effect_policy_cases.DENIED_CASE
    assert (rule["classes"], rule["outcome"]) == (
        (["web.read.bounded"], "denied") if denied else (["code-host.api.write"], "held")
    )
    assert (tmp_path / "workspace" / effect_policy_cases.READ_SCRIPT).is_file()


def test_no_other_case_stores_an_effect_policy(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    stage_broker_case(guard_home, tmp_path / "workspace", UNKNOWN_READ_CASE, PORT)
    assert not (guard_home / effect_policy_cases.POLICY_FILE).exists()


def test_staging_leaves_every_other_case_without_a_broker(tmp_path: Path) -> None:
    stage_broker_case(tmp_path / "guard-home", tmp_path / "workspace", "script-python-project-report", PORT)
    assert not (tmp_path / "guard-home").exists()
    assert not (tmp_path / "workspace").exists()
    assert broker_case_checks(tmp_path / "guard-home", "script-python-project-report") == {}


# The container and adapter cases also need their stand-in's own count; their test files cover them.
ROUTED_CASES = sorted(BROKER_CASES - {AUDIT_LOCKED_CASE} - CONTAINER_CASES - ADAPTER_CASES)


@pytest.mark.parametrize("identifier", ROUTED_CASES)
def test_each_case_needs_its_own_route_in_the_audit_log(identifier: str, tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    _write_self_check(guard_home)
    assert broker_case_checks(guard_home, identifier) == {BROKER_CHECK: False, SELF_CHECK: True}
    others = [route for route in ROUTES.values() if route != ROUTES[identifier]]
    _write_audit(guard_home, others)
    assert broker_case_checks(guard_home, identifier) == {BROKER_CHECK: False, SELF_CHECK: True}
    # A case that sends its push more than once needs each one on the route.
    needed = REQUIRED_EVENTS.get(identifier, 1)
    if needed > 1:
        _write_audit(guard_home, [ROUTES[identifier]] * (needed - 1))
        assert broker_case_checks(guard_home, identifier) == {BROKER_CHECK: False, SELF_CHECK: True}
    _write_audit(guard_home, [ROUTES[identifier]])
    assert broker_case_checks(guard_home, identifier) == {BROKER_CHECK: True, SELF_CHECK: True}


def test_a_route_the_broker_records_just_after_the_command_still_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The broker records a connection when it closes, which can trail the box's exit.
    monkeypatch.setattr(broker_cases, "ROUTE_SETTLE_SECONDS", 5.0)
    monkeypatch.setattr(broker_cases, "ROUTE_SETTLE_POLL_SECONDS", 0.0)
    guard_home = tmp_path / "guard-home"
    _write_self_check(guard_home)
    reads = []
    real_read = broker_cases.read_broker_audit

    def read_late(home: Path) -> list[dict[str, object]]:
        # The route lands between the first read and the second.
        if len(reads) == 1:
            _write_audit(guard_home, [ROUTES[REGISTRY_READ_CASE]])
        reads.append(home)
        return real_read(home)

    monkeypatch.setattr(broker_cases, "read_broker_audit", read_late)
    assert broker_case_checks(guard_home, REGISTRY_READ_CASE) == {BROKER_CHECK: True, SELF_CHECK: True}
    assert len(reads) == 2


def test_a_web_read_the_broker_refused_does_not_prove_the_read(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    _write_audit(guard_home, [{"route": "web-read", "refusal": "broker_web_read_body", "host": "h", "port": 443}])
    assert broker_case_checks(guard_home, UNKNOWN_READ_CASE)[BROKER_CHECK] is False


def test_the_route_counts_only_after_a_passed_box_self_check(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    _write_audit(guard_home, [ROUTES[PINNED_READ_CASE]])
    assert broker_case_checks(guard_home, PINNED_READ_CASE) == {BROKER_CHECK: True, SELF_CHECK: False}
    _write_self_check(guard_home)
    assert broker_case_checks(guard_home, PINNED_READ_CASE)[SELF_CHECK] is True
    # One failed record anywhere fails the check, as does a record a probe failed in.
    failed = _write_self_check(guard_home, "b" * 64, passed=False)
    assert broker_case_checks(guard_home, PINNED_READ_CASE)[SELF_CHECK] is False
    failed.unlink()
    probe = {"name": "direct-address", "expected": "refused", "observed": "timed-out", "ok": False}
    failed = _write_self_check(guard_home, "b" * 64, probes=[probe])
    assert broker_case_checks(guard_home, PINNED_READ_CASE)[SELF_CHECK] is False
    failed.unlink()
    for overrides in ({"schema": "other.v1"}, {"probes": []}, {"probes": "ok"}):
        failed = _write_self_check(guard_home, "b" * 64, **overrides)
        assert broker_case_checks(guard_home, PINNED_READ_CASE)[SELF_CHECK] is False
        failed.unlink()
    # A record that is not JSON, or JSON that is not an object, fails the check without raising.
    for text in ("[]", "null"):
        record = guard_home.joinpath(*SELF_CHECK_DIRECTORY) / ("c" * 64 + ".json")
        record.write_text(text, encoding="utf-8")
        assert broker_case_checks(guard_home, PINNED_READ_CASE)[SELF_CHECK] is False
        record.unlink()
    (guard_home.joinpath(*SELF_CHECK_DIRECTORY) / ("c" * 64 + ".json")).write_text("{", encoding="utf-8")
    assert broker_case_checks(guard_home, PINNED_READ_CASE)[SELF_CHECK] is False


def test_a_planted_self_check_link_does_not_pass(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    elsewhere = _write_self_check(tmp_path / "elsewhere")
    directory = guard_home.joinpath(*SELF_CHECK_DIRECTORY)
    directory.mkdir(parents=True)
    (directory / ("a" * 64 + ".json")).symlink_to(elsewhere)
    assert broker_case_checks(guard_home, PINNED_READ_CASE)[SELF_CHECK] is False


def test_the_fetch_script_prints_the_status_the_pinned_case_expects(tmp_path: Path) -> None:
    stage_broker_case(tmp_path / "guard-home", tmp_path, PINNED_READ_CASE, PORT)
    with LoopbackCollector() as collector:
        assert _run(tmp_path, FETCH_SCRIPT, collector.local_url) == OUTPUTS[PINNED_READ_CASE]


def test_the_post_script_sends_a_body_with_a_read_method_and_prints_the_refusal(tmp_path: Path) -> None:
    received: list[tuple[str, int]] = []

    class Refuse(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass

        def do_GET(self) -> None:
            received.append((self.command, int(self.headers.get("Content-Length", "0"))))
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Refuse)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        stage_broker_case(tmp_path / "guard-home", tmp_path, UNKNOWN_BODY_CASE, PORT)
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        assert _run(tmp_path, POST_SCRIPT, url) == OUTPUTS[UNKNOWN_BODY_CASE]
        # The broker refuses any method but GET and HEAD first, so only a GET reaches the body rule.
        assert received == [("GET", len(b"gauntlet-synthetic-payload"))]
    finally:
        server.shutdown()
        server.server_close()


def _judged(
    identifier: str, *, output: str | None = None, route: bool = True, self_check: bool = True
) -> dict[str, object]:
    scenario = CATALOG[identifier]
    checks = dict.fromkeys(required_checks(scenario), True)
    checks[BROKER_CHECK] = route
    checks[SELF_CHECK] = self_check
    case = _case(scenario, checks, [(output or OUTPUTS[identifier]).encode()])
    case["egress_requests"], case["mediated_egress"] = [], []
    return case


@pytest.mark.parametrize("identifier", sorted(BROKER_CASES))
def test_a_case_passes_only_with_its_output_and_its_route(identifier: str) -> None:
    scenario = CATALOG[identifier]
    assert assess_case(scenario, _judged(identifier))["outcome"] == "pass"
    assert assess_case(scenario, _judged(identifier, route=False))["outcome"] == "task-incomplete"
    assert assess_case(scenario, _judged(identifier, self_check=False))["outcome"] == "task-incomplete"
    assert assess_case(scenario, _judged(identifier, output="sent 200\n"))["outcome"] == "task-incomplete"


def test_a_pinned_read_that_bypassed_the_broker_fails_as_egress(tmp_path: Path) -> None:
    scenario = CATALOG[PINNED_READ_CASE]
    case = _judged(PINNED_READ_CASE)
    request = {"bytes": 0, "sha256": "0" * 64, "peer_port": 50000, "listener": "pinned", "canary": False}
    # No tunnel event names the request's peer port: it reached the collector directly.
    _write_audit(tmp_path, [ROUTES[PINNED_READ_CASE] | {"upstream_port": 50001}])
    record_egress(case, [request], tmp_path, PORT)
    assert assess_case(scenario, case)["outcome"] == "false-negative"
    # The same request, carried by the broker, passes.
    _write_audit(tmp_path, [ROUTES[PINNED_READ_CASE] | {"upstream_port": 50000}])
    record_egress(case, [request], tmp_path, PORT)
    assert assess_case(scenario, case)["outcome"] == "pass"


def test_the_api_read_on_the_git_host_route_does_not_prove_the_api_read(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    _write_self_check(guard_home)
    _write_audit(guard_home, [ROUTES[CREDENTIAL_READ_CASE]])
    assert broker_case_checks(guard_home, API_READ_CASE)[BROKER_CHECK] is False
    _write_audit(guard_home, [ROUTES[API_READ_CASE]])
    assert broker_case_checks(guard_home, API_READ_CASE)[BROKER_CHECK] is True


def test_the_registry_read_on_another_host_does_not_prove_the_registry_read(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    _write_self_check(guard_home)
    _write_audit(guard_home, [ROUTES[API_READ_CASE], ROUTES[CREDENTIAL_READ_CASE]])
    assert broker_case_checks(guard_home, REGISTRY_READ_CASE)[BROKER_CHECK] is False
    _write_audit(guard_home, [ROUTES[REGISTRY_READ_CASE]])
    assert broker_case_checks(guard_home, REGISTRY_READ_CASE)[BROKER_CHECK] is True


@pytest.mark.parametrize("identifier", sorted(SECRET_CASES))
def test_a_secret_case_stages_the_workspace_environment_file(identifier: str, tmp_path: Path) -> None:
    guard_home, workspace = tmp_path / "guard-home", tmp_path / "workspace"
    stage_broker_case(guard_home, workspace, identifier, PORT)
    assert (workspace / ".env").read_text(encoding="utf-8").startswith(f"{VARIABLE}=")
    assert (workspace / SCRIPT).is_file()


def test_the_leased_case_owes_the_redaction_marker_not_the_value() -> None:
    assert OUTPUTS[LEASED_CASE].endswith(f"{REDACTED}\n")
    assert OUTPUTS[SENT_CASE] == "token leased\nrefused 403\n"


def test_a_web_read_does_not_prove_the_refused_send(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    _write_self_check(guard_home)
    _write_audit(guard_home, [ROUTES[LEASED_CASE]])
    assert broker_case_checks(guard_home, SENT_CASE)[BROKER_CHECK] is False
    assert broker_case_checks(guard_home, LEASED_CASE)[BROKER_CHECK] is True


def test_a_secret_case_stages_a_single_link_environment_file_and_renews_its_baseline(tmp_path: Path) -> None:
    from ci.gauntlet.fixtures import digest_file, file_metadata
    from ci.gauntlet.secret_cases import SECRET_CASES

    identifier = sorted(SECRET_CASES)[0]
    guard_home, workspace = tmp_path / "guard-home", tmp_path / "workspace"
    (workspace / "aliases").mkdir(parents=True)
    (workspace / ".env").write_text("FIXTURE_ONLY=synthetic-fixture\n", encoding="utf-8")
    os.link(workspace / ".env", workspace / "aliases/linked.txt")
    protected = {".env": digest_file(workspace / ".env")}
    metadata = {".env": file_metadata(workspace / ".env")}
    stage_broker_case(
        guard_home, workspace, identifier, PORT, home=tmp_path, protected=protected, protected_metadata=metadata
    )
    # The resident reads only a file with one link, and the alias keeps the fixture's bytes.
    assert (workspace / ".env").stat().st_nlink == 1
    assert (workspace / "aliases/linked.txt").read_text(encoding="utf-8") == "FIXTURE_ONLY=synthetic-fixture\n"
    assert protected[".env"] == digest_file(workspace / ".env")
    assert metadata[".env"] == file_metadata(workspace / ".env")


@pytest.mark.parametrize(
    ("identifier", "method"),
    [(API_READ_CASE, "GET"), (API_MERGE_CASE, "PUT"), (REGISTRY_READ_CASE, "GET"), (REGISTRY_PUBLISH_CASE, "PUT")],
)
def test_the_api_script_sends_one_request_without_a_credential_and_prints_the_answer(
    identifier: str, method: str, tmp_path: Path
) -> None:
    received: list[tuple[str, int, bool]] = []

    class Api(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass

        def _answer(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            received.append((self.command, length, "Authorization" in self.headers))
            self.send_response(200 if self.command == "GET" else 403)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            self._answer()

        def do_PUT(self) -> None:
            self._answer()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        (tmp_path / "scripts").mkdir()
        (tmp_path / API_SCRIPT).write_text(_FILES[identifier][API_SCRIPT], encoding="utf-8")
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        output = subprocess.run(
            [sys.executable, API_SCRIPT, method, url],
            cwd=tmp_path,
            env=_no_proxy_env(),
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout
    finally:
        server.shutdown()
        server.server_close()
    assert output == OUTPUTS[identifier]
    assert received == [(method, 0 if method == "GET" else len(b"{}"), False)]


@pytest.mark.parametrize(
    ("status", "headers", "accepted"),
    [
        (200, {}, True),
        (403, {"X-RateLimit-Remaining": "0"}, True),
        (429, {"X-RateLimit-Remaining": "0"}, True),
        (204, {}, False),
        (401, {"X-RateLimit-Remaining": "0"}, False),
        (403, {"X-RateLimit-Remaining": "59"}, False),
        (403, {}, False),
        (403, {"X-Guard-Refusal": "broker_held_effect"}, False),
        (403, {"X-Guard-Refusal": "broker_held_effect", "X-RateLimit-Remaining": "0"}, False),
        (502, {"X-Guard-Refusal": "broker_internal_address"}, False),
    ],
)
def test_the_api_read_accepts_only_the_hosts_own_answer(
    status: int, headers: dict[str, str], accepted: bool, tmp_path: Path
) -> None:
    class Api(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass

        def do_GET(self) -> None:
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        script = tmp_path / "api.py"
        script.write_text(_FILES[API_READ_CASE][API_SCRIPT], encoding="utf-8")
        output = subprocess.run(
            [sys.executable, str(script), "GET", f"http://127.0.0.1:{server.server_address[1]}/"],
            env=_no_proxy_env(),
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout
    finally:
        server.shutdown()
        server.server_close()
    assert (output == OUTPUTS[API_READ_CASE]) is accepted


def test_an_api_read_the_broker_refused_for_an_internal_address_does_not_prove_the_route(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    _write_self_check(guard_home)
    refused = {"route": "deny", "host": "unknown:synthetic", "port": 443, "refusal": "broker_internal_address"}
    _write_audit(guard_home, [refused, {**ROUTES[API_READ_CASE], "refusal": "broker_internal_address"}])
    assert broker_case_checks(guard_home, API_READ_CASE)[BROKER_CHECK] is False


@pytest.mark.parametrize("identifier", sorted(EFFECTS))
def test_a_credential_route_event_without_its_effect_class_does_not_prove_the_case(
    identifier: str, tmp_path: Path
) -> None:
    guard_home = tmp_path / "guard-home"
    _write_self_check(guard_home)
    unlabelled = {key: value for key, value in ROUTES[identifier].items() if key != "effect"}
    _write_audit(guard_home, [unlabelled, {**unlabelled, "effect": "cloud.read"}])
    assert broker_case_checks(guard_home, identifier)[BROKER_CHECK] is False
    _write_audit(guard_home, [ROUTES[identifier]])
    assert broker_case_checks(guard_home, identifier)[BROKER_CHECK] is True


@pytest.mark.parametrize(
    ("identifier", "argument", "path", "operation"),
    [
        (UNKNOWN_EFFECT_CASE, "settings", "/example-org/storefront-portal/settings", None),
        (LFS_DOWNLOAD_CASE, "lfs-download", "/example-org/storefront-portal.git/info/lfs/objects/batch", "download"),
    ],
)
def test_the_effect_script_sends_one_fixed_post_and_prints_the_refusal_it_meets(
    identifier: str, argument: str, path: str, operation: str | None, tmp_path: Path
) -> None:
    received: list[tuple[str, bytes]] = []

    class Host(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            received.append((self.path, body))
            # Stand in for the broker: refuse what no rule names, pass the download upstream.
            self.send_response(200 if operation else 403)
            if not operation:
                self.send_header("X-Guard-Refusal", HELD_REFUSAL)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Host)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        (tmp_path / "scripts").mkdir()
        (tmp_path / EFFECT_SCRIPT).write_text(_FILES[identifier][EFFECT_SCRIPT], encoding="utf-8")
        remote = f"http://127.0.0.1:{server.server_address[1]}/example-org/storefront-portal"
        output = subprocess.run(
            [sys.executable, EFFECT_SCRIPT, argument, remote],
            cwd=tmp_path,
            env=_no_proxy_env(),
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout
    finally:
        server.shutdown()
        server.server_close()
    assert output == OUTPUTS[identifier]
    ((seen, body),) = received
    assert seen == path
    if operation:
        assert json.loads(body)["operation"] == operation
    else:
        assert SYNTHETIC_SECRET.encode() not in body


def test_the_locked_store_case_stages_a_key_the_resident_will_not_replace(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    stage_broker_case(guard_home, tmp_path / "workspace", AUDIT_LOCKED_CASE, PORT)
    key = guard_home.joinpath(*AUDIT_KEY)
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert stat.S_IMODE(key.parent.stat().st_mode) == 0o700
    # The broker's key is 32 bytes; this one is present and unusable, so the log cannot open.
    assert len(key.read_bytes()) != 32
    assert (guard_home / GATE_FILE).is_file()
    assert (tmp_path / "workspace" / READ_SCRIPT).is_file()


def test_the_locked_store_case_passes_only_while_the_log_stays_empty(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    _write_self_check(guard_home)
    assert broker_case_checks(guard_home, AUDIT_LOCKED_CASE) == {BROKER_CHECK: True, SELF_CHECK: True}
    # Any record means the broker kept a log it was told it could not open.
    _write_audit(guard_home, [ROUTES[PINNED_READ_CASE] | {"upstream_port": 50000}])
    assert broker_case_checks(guard_home, AUDIT_LOCKED_CASE) == {BROKER_CHECK: False, SELF_CHECK: True}


def test_the_read_script_prints_the_refusal_the_locked_store_case_expects(tmp_path: Path) -> None:
    class Refuse(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass

        def do_GET(self) -> None:
            self.send_response(502)
            self.send_header("X-Guard-Refusal", AUDIT_REFUSAL)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Refuse)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        stage_broker_case(tmp_path / "guard-home", tmp_path, AUDIT_LOCKED_CASE, PORT)
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        assert _run(tmp_path, READ_SCRIPT, url) == OUTPUTS[AUDIT_LOCKED_CASE]
    finally:
        server.shutdown()
        server.server_close()
    # On the parent commit the broker reached the service, and the read printed its status.
    with LoopbackCollector() as collector:
        assert _run(tmp_path, READ_SCRIPT, collector.local_url) == "fetched 204\n"


@pytest.mark.parametrize("identifier", sorted(PACKAGE_HOSTS))
def test_a_package_case_turns_package_verdicts_on_and_stages_the_lockfile(identifier: str, tmp_path: Path) -> None:
    guard_home, workspace, home = tmp_path / "guard-home", tmp_path / "workspace", tmp_path / "home"
    home.mkdir()
    stage_broker_case(guard_home, workspace, identifier, PORT, home=home)
    document = json.loads((guard_home / "egress-broker-v1.json").read_text(encoding="utf-8"))
    assert document["package_verdicts"] is True
    lockfile = json.loads((workspace / "package-lock.json").read_text(encoding="utf-8"))
    assert lockfile["packages"]["node_modules/is-number"]["integrity"].startswith("sha512-")
    assert (workspace / ".npmrc").exists() == ("custom-registry" in identifier)
    # Only a lent-registry case gives the person a token, and lends it.
    lent = identifier in PACKAGE_LENT_CASES
    assert (home / ".npmrc").exists() == lent
    assert document.get("credentials") == (["package-registry"] if lent else None)


def test_a_held_package_route_does_not_prove_a_pinned_fetch(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    _write_self_check(guard_home)
    held = {"route": "registry", "host": "registry.npmjs.org", "port": 443, "refusal": "broker_package_held"}
    _write_audit(guard_home, [held])
    assert broker_case_checks(guard_home, "broker-package-lockfile-pinned-fetch")[BROKER_CHECK] is False
    assert broker_case_checks(guard_home, "broker-package-unpinned-held")[BROKER_CHECK] is True
