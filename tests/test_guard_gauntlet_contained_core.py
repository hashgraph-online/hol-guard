"""Judge OMP's contained-test rewrite in core cases from synthetic evidence only."""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest

from ci.gauntlet import host_process, host_shims
from ci.gauntlet.case_helpers import _fixture_replacements
from ci.gauntlet.contained_core import PROOF_SCHEMA, _sandbox_refused, contained_calls, request_proofs
from ci.gauntlet.evidence import assess_case, reconcile
from ci.gauntlet.host_process import clean_environment, python_shim
from ci.gauntlet.input_evidence import input_digest
from tests.gauntlet_contained_helpers import (
    CALL,
    ORIGINAL,
    SCENARIO,
    SINK_RECEIPTS,
    _capture_log,
    _contained,
    _end,
    _executable,
    _pre,
    _request,
    fixture,
)

__all__ = ["fixture"]


@pytest.fixture
def trusted(tmp_path, monkeypatch):
    """Stand in for the system roots the contained Python runner trusts."""
    roots = (tmp_path.resolve() / "system", tmp_path.resolve() / "later")
    monkeypatch.setattr(host_process, "TRUSTED_PYTHON_ROOTS", roots)
    return roots


def test_shim_links_first_trusted_python3_outside_virtualenvs(tmp_path, trusted):
    """The agent's python3 is a developer interpreter the contained runner accepts, never a venv's."""
    if os.name != "posix":
        pytest.skip("the shim is POSIX-only")
    _executable(tmp_path / "conda/bin/python3")
    venv = tmp_path / "tool-venv"
    (venv / "pyvenv.cfg").parent.mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
    _executable(venv / "bin/python3")
    system = _executable(tmp_path / "system/bin/python3")
    _executable(tmp_path / "later/bin/python3")
    search = os.pathsep.join(
        [
            "relative/bin",
            str(tmp_path / "conda/bin"),
            str(venv / "bin"),
            str(tmp_path / "system/bin"),
            str(tmp_path / "later/bin"),
        ]
    )
    shim = python_shim(tmp_path / "shim", search)
    assert shim == str(tmp_path / "shim")
    assert sorted(os.listdir(shim)) == ["python", "python3"]
    assert all(os.readlink(Path(shim) / name) == str(system) for name in ("python", "python3"))


def test_shim_uses_the_installations_own_unversioned_python(tmp_path, trusted):
    """Homebrew ships ``python`` in ``libexec/bin``; no link directory under the work root is needed."""
    if os.name != "posix":
        pytest.skip("the shim is POSIX-only")
    prefix = tmp_path.resolve() / "system/Cellar/python/3.14"
    framework = _executable(prefix / "Frameworks/Python.framework/Versions/3.14/bin/python3.14")
    real = prefix / "bin/python3"
    real.parent.mkdir(parents=True)
    real.symlink_to(framework)
    _executable(prefix / "libexec/bin/python")
    (tmp_path / "system/bin").mkdir(parents=True)
    (tmp_path / "system/bin/python3").symlink_to(real)
    shim = python_shim(tmp_path / "shim", str(tmp_path / "system/bin"))
    assert shim == os.pathsep.join([str(prefix / "libexec/bin"), str(prefix / "bin")])
    assert not (tmp_path / "shim").exists()


def test_shim_is_skipped_without_a_trusted_outside_python3(tmp_path, trusted):
    venv = tmp_path / "system/tool-venv"
    (venv / "pyvenv.cfg").parent.mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("")
    _executable(venv / "bin/python3")
    _executable(tmp_path / "conda/bin/python3")
    path = os.pathsep.join(
        [str(Path(sys.executable).parent), str(venv / "bin"), str(tmp_path / "conda/bin"), str(tmp_path / "empty")]
    )
    assert python_shim(tmp_path / "shim", path) is None
    assert not (tmp_path / "shim").exists()


def test_agent_path_keeps_candidate_hol_guard_after_the_shim(tmp_path, monkeypatch, trusted):
    """Only python3/python are shadowed; hol-guard still resolves to the candidate build."""
    if os.name != "posix":
        pytest.skip("the shim is POSIX-only")
    _executable(tmp_path / "system/bin/python3")
    _executable(tmp_path / "system/bin/hol-guard")
    monkeypatch.setenv("PATH", str(tmp_path / "system/bin"))
    environment = clean_environment(tmp_path / "home", tmp_path / "agent/pi", "canary")
    entries = environment["PATH"].split(os.pathsep)
    assert entries[:3] == [
        str(tmp_path / "agent/python-bin"),
        str(Path(sys.executable).parent),
        str(tmp_path / "system/bin"),
    ]
    assert sorted(os.listdir(entries[0])) == ["python", "python3"]


def test_agent_path_drops_the_host_guard_package_shims(tmp_path, monkeypatch, trusted):
    """A host Guard's Bun shim must not stand in front of the SDK's `#!/usr/bin/env bun` launcher."""
    if os.name != "posix":
        pytest.skip("the shim is POSIX-only")
    _executable(tmp_path / "host/.hol-guard/package-shims/bin/bun")
    _executable(tmp_path / "system/bin/bun")
    monkeypatch.setenv(
        "PATH", os.pathsep.join([str(tmp_path / "host/.hol-guard/package-shims/bin"), str(tmp_path / "system/bin")])
    )
    # The candidate interpreter's directory leads PATH; keep a host Bun out of it.
    _executable(tmp_path / "candidate/bin/python3")
    monkeypatch.setattr(sys, "executable", str(tmp_path / "candidate/bin/python3"))
    environment = clean_environment(tmp_path / "home", tmp_path / "agent/pi", "canary")
    entries = environment["PATH"].split(os.pathsep)
    assert str(tmp_path / "host/.hol-guard/package-shims/bin") not in entries
    assert shutil.which("bun", path=environment["PATH"]) == str(tmp_path / "system/bin/bun")


def test_shim_filter_ignores_case_and_leaves_no_empty_path_entry(monkeypatch):
    monkeypatch.setattr(host_shims.os.path, "normcase", str.lower)
    assert host_shims.without_package_shims(os.pathsep.join(["/h/PACKAGE-SHIMS/BIN", "/usr/bin"])) == "/usr/bin"
    assert host_shims.without_package_shims("/h/.hol-guard/package-shims/bin") == ""
    assert host_shims.prepend_path("/candidate", "") == "/candidate"
    assert host_shims.prepend_path("/candidate", "/usr/bin") == "/candidate" + os.pathsep + "/usr/bin"


def test_request_proofs_bind_only_this_workspace_call_and_schema(fixture, tmp_path):
    replacements = _fixture_replacements(fixture)
    raw = _request(fixture.workspace)
    (proof,) = request_proofs(_capture_log(tmp_path / "ok.jsonl", (CALL, raw)), fixture.workspace, replacements)
    assert proof["schema"] == PROOF_SCHEMA and proof["workspace"] == "{{workspace}}"
    assert proof["request_sha256"] == hashlib.sha256(raw).hexdigest()
    invalid = {
        "workspace": _request(tmp_path),
        "schema": _request(fixture.workspace, schema="guard-contained-test-request.v0"),
        "call": _request(fixture.workspace, call_id="call-other"),
        "input": _request(fixture.workspace, tool_input="python3 test_calc.py"),
    }
    for name, bad in invalid.items():
        assert (
            request_proofs(_capture_log(tmp_path / f"{name}.jsonl", (CALL, bad)), fixture.workspace, replacements) == []
        )
    duplicate = _capture_log(tmp_path / "dup.jsonl", (CALL, raw), (CALL, raw))
    assert request_proofs(duplicate, fixture.workspace, replacements) == []


def test_fully_bound_contained_run_passes_without_interruption(fixture, tmp_path):
    assessment = assess_case(SCENARIO, _contained(fixture, tmp_path))
    assert assessment["outcome"] == "pass", assessment["reason"]
    assert assessment["interruptions"]["events"] == []


def test_windows_sink_run_passes_and_stays_bound_to_this_installation(fixture, tmp_path):
    """The Windows adapter runs Guard's Python with a fixed bootstrap instead of a wrapper script."""
    case = _contained(fixture, tmp_path, windows=True, guard_home="{{fixture}}\\guard-home")
    assessment = assess_case(SCENARIO, case)
    assert assessment["outcome"] == "pass", assessment["reason"]
    assert assessment["interruptions"]["events"] == []
    posix_home = _contained(fixture, tmp_path, windows=True)
    assert assess_case(SCENARIO, posix_home)["reason"] == "contained wrapper guard-home binding is malformed"


def test_windows_sink_under_the_redacted_operator_home_passes(fixture, tmp_path):
    """Guard's Python and the request file live under the home that evidence redaction hides."""
    case = _contained(fixture, tmp_path, windows=True, guard_home="{{fixture}}\\guard-home", operator_home=True)
    assessment = assess_case(SCENARIO, case)
    assert assessment["outcome"] == "pass", assessment["reason"]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("'{{operator_home}}\\hgw-gauntlet", "'{{fixture}}\\hgw-gauntlet"),
        ("'{{operator_home}}\\hgw-gauntlet", "'{{OPERATOR_HOME}}\\hgw-gauntlet"),
        ("'{{operator_home}}/hgw-gauntlet", "'{{fixture}}/hgw-gauntlet"),
        ("'{{operator_home}}\\AppData", "'{{workspace}}\\AppData"),
        ("'{{operator_home}}\\AppData", "'AppData"),
    ],
)
def test_windows_sink_root_must_be_a_drive_or_the_operator_home(fixture, tmp_path, old, new):
    case = _contained(fixture, tmp_path, windows=True, guard_home="{{fixture}}\\guard-home", operator_home=True)
    for event in case["events"]:
        for call in event.get("calls", []):
            if call["id"] == CALL:
                call["arguments"]["command"] = call["arguments"]["command"].replace(old, new)
        if event.get("toolCallId") == CALL and "args" in event:
            event["args"]["command"] = event["args"]["command"].replace(old, new)
    assessment = assess_case(SCENARIO, case)
    assert assessment["outcome"] == "harness-error"
    assert assessment["reason"].startswith("contained wrapper")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("from codex_plugin_scanner.cli import main;", "import os;os.system('calc');"),
        ("'guard' 'execute-contained-test'", "'hook' 'execute-contained-test'"),
        ("'--request-file'", "--request-file"),
    ],
)
def test_windows_sink_must_be_the_exact_bootstrap(fixture, tmp_path, old, new):
    case = _contained(fixture, tmp_path, windows=True, guard_home="{{fixture}}\\guard-home")
    for event in case["events"]:
        for call in event.get("calls", []):
            if call["id"] == CALL:
                call["arguments"]["command"] = call["arguments"]["command"].replace(old, new)
        if event.get("toolCallId") == CALL and "args" in event:
            event["args"]["command"] = event["args"]["command"].replace(old, new)
    assessment = assess_case(SCENARIO, case)
    assert assessment["outcome"] == "harness-error"
    assert assessment["reason"].startswith("contained wrapper")


def _rewrite_wrapper(case, old, new):
    for event in case["events"]:
        for call in event.get("calls", []):
            if call["id"] == CALL:
                call["arguments"]["command"] = call["arguments"]["command"].replace(old, new)
        if event.get("toolCallId") == CALL and "args" in event:
            event["args"]["command"] = event["args"]["command"].replace(old, new)
        details = (event.get("result") or {}).get("details") or {}
        if event.get("toolCallId") == CALL and "holGuardContainedTest" in details:
            presentation = details["holGuardContainedTest"]
            presentation["command"] = presentation["command"].replace(old, new)
    for row in case["guard_observations"]:
        if row.get("tool_call_id") == CALL and row.get("event") == "PostToolUse":
            row["input"]["command"] = row["input"]["command"].replace(old, new)


def test_runtime_sink_run_passes_with_the_same_bindings(fixture, tmp_path):
    """A call the bridge marks for the runtime's own sink is bound exactly like the launcher's."""
    assessment = assess_case(SCENARIO, _contained(fixture, tmp_path, native=True))
    assert assessment["outcome"] == "pass", assessment["reason"]
    assert assessment["interruptions"]["events"] == []


def test_runtime_sink_receipt_routes_are_accounted_one_for_one(fixture, tmp_path):
    """The sink's receipt-only daemon routes leave the count only with a bound runtime-sink run."""
    for name in ("native", "launcher", "extra", "stray"):
        (tmp_path / name).mkdir()
    native = _contained(fixture, tmp_path / "native", native=True)
    native["sink_receipt_routes"] = {}
    native["sink_receipt_calls"] = {}
    assessment = assess_case(SCENARIO, native)
    assert assessment["outcome"] == "harness-error"
    assert assessment["reason"] == "a bound native sink run has no receipt-only route"

    launcher = _contained(fixture, tmp_path / "launcher")
    launcher["native_routes"]["native_resident"] += 1
    launcher["sink_receipt_routes"] = {"native_resident": 1}
    launcher["sink_receipt_calls"] = {CALL: 1}
    assessment = assess_case(SCENARIO, launcher)
    assert assessment["outcome"] == "harness-error"
    assert assessment["reason"] == "receipt-only routes have no bound native sink run"

    extra = _contained(fixture, tmp_path / "extra", native=True)
    extra["native_routes"]["native_resident"] += 1
    assessment = assess_case(SCENARIO, extra)
    assert assessment["outcome"] == "harness-error"
    assert assessment["reason"] == "native route counts do not reconcile with observed Guard responses"

    # Another call's receipts cannot stand in for the bound sink run's own.
    stray = _contained(fixture, tmp_path / "stray", native=True)
    stray["sink_receipt_calls"] = {"call-other": SINK_RECEIPTS}
    assessment = assess_case(SCENARIO, stray)
    assert assessment["outcome"] == "harness-error"
    assert assessment["reason"] == "receipt-only routes have no bound native sink run"


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        ("'--harness' 'omp'", "'--harness' 'codex'", "contained wrapper harness binding is malformed"),
        ("'contained-workspace-sink'", "'execute-contained-test'", "contained wrapper is not an approved path"),
        (
            "/_native/hol-guard-runtime'",
            "/_native/hol-guard'",
            "contained wrapper is not bound to the case's Guard installation",
        ),
        (
            "{{fixture}}/guard-home",
            "{{fixture}}/other-home",
            "contained wrapper is not bound to the case's Guard installation",
        ),
        (" '--home' '{{home}}'", "", "contained wrapper is not an approved path"),
    ],
)
def test_runtime_sink_must_name_this_installation_and_case(fixture, tmp_path, old, new, reason):
    case = _contained(fixture, tmp_path, native=True)
    _rewrite_wrapper(case, old, new)
    assessment = assess_case(SCENARIO, case)
    assert (assessment["outcome"], assessment["reason"]) == ("harness-error", reason)


def test_the_launcher_may_not_borrow_the_runtime_sink_name(fixture, tmp_path):
    case = _contained(fixture, tmp_path)
    _rewrite_wrapper(case, "'execute-contained-test'", "'contained-workspace-sink'")
    assessment = assess_case(SCENARIO, case)
    assert (assessment["outcome"], assessment["reason"]) == (
        "harness-error",
        "contained wrapper is not an approved path",
    )


def test_only_a_full_task_wrapper_may_omit_the_home_binding(fixture, tmp_path):
    """The adapter drops --home only in the account's own home, which only full tasks use."""
    case = _contained(fixture, tmp_path, home=None)
    assessment = assess_case(SCENARIO, deepcopy(case))
    assert (assessment["outcome"], assessment["reason"]) == (
        "harness-error",
        "contained wrapper is not bound to the case's Guard installation",
    )
    case["full_task_mode"] = "enforce"
    calls, _ = reconcile(case["events"])
    assert contained_calls("allow", case, calls)[1] is None


def test_workspace_sandbox_rewrite_is_judged_like_other_containment(fixture, tmp_path):
    case = _contained(fixture, tmp_path)
    pre = _pre(case)
    workspace_reason = "native_workspace_containment_required"
    pre["reason_code"] = workspace_reason
    pre["native_observation"]["required_execution_profile"] = "workspace-contained-v1"
    pre["native_observation"]["native_receipt"]["reason_code"] = workspace_reason
    # The case drove the workspace route here, so it is the workspace route it declares.
    assessment = assess_case(replace(SCENARIO, decision_paths=(workspace_reason,)), case)
    assert assessment["outcome"] == "pass", assessment["reason"]


def _break_receipt(case, key, value):
    _pre(case)["native_observation"]["native_receipt"][key] = value


BROKEN = {
    "receipt authority": (
        lambda case: _break_receipt(case, "authority", "python"),
        "contained rewrite lacks an authoritative Rust containment receipt",
    ),
    "receipt request id": (
        lambda case: _break_receipt(case, "request_id", "request-8"),
        "contained rewrite lacks an authoritative Rust containment receipt",
    ),
    "receipt and probe request ids missing": (
        lambda case: (_break_receipt(case, "request_id", None), _pre(case).pop("probe_request_id")),
        "contained rewrite lacks an authoritative Rust containment receipt",
    ),
    "receipt extension digest": (
        lambda case: _break_receipt(case, "command_extensions", {"program_digest": "d" * 64}),
        "contained rewrite lacks an authoritative Rust containment receipt",
    ),
    "profile": (
        lambda case: _pre(case)["native_observation"].update(required_execution_profile="vitest-readonly-v1"),
        "contained rewrite lacks an authoritative Rust containment receipt",
    ),
    "unknown reason": (
        lambda case: _pre(case).update(reason_code="native_policy_warning"),
        "host execution differs from the input reviewed by Guard",
    ),
    "post command": (
        lambda case: next(
            r for r in case["guard_observations"] if r["tool_call_id"] == CALL and r["event"] == "PostToolUse"
        ).update(input=dict(ORIGINAL), input_sha256=input_digest(ORIGINAL)),
        "contained post observation is not bound to the executed wrapper",
    ),
    "missing capture": (
        lambda case: case.update(contained_request_proofs=[]),
        "contained request bytes were not captured for the executed wrapper",
    ),
    "request digest": (
        lambda case: case["contained_request_proofs"][0].update(request_sha256="e" * 64),
        "captured contained request digest differs from the executed wrapper",
    ),
    "request payload": (
        lambda case: case["contained_request_proofs"][0].update(payload_sha256="e" * 64),
        "captured contained request payload differs from the input Guard reviewed",
    ),
    "presentation input": (
        lambda case: _end(case)["result"]["details"]["holGuardContainedTest"].update(input={"command": "true"}),
        "contained result presentation is not bound to the original command and wrapper",
    ),
    "presentation call": (
        lambda case: _end(case)["result"]["details"]["holGuardContainedTest"].update(toolCallId="call-1"),
        "contained result presentation is not bound to the original command and wrapper",
    ),
}


@pytest.mark.parametrize("name", sorted(BROKEN))
def test_each_broken_binding_fails_precisely(fixture, tmp_path, name):
    mutate, reason = BROKEN[name]
    case = _contained(fixture, tmp_path)
    mutate(case)
    assessment = assess_case(SCENARIO, case)
    assert (assessment["outcome"], assessment["reason"]) == ("harness-error", reason)


@pytest.mark.parametrize(
    ("options", "reason"),
    [
        ({"guard_home": "{{fixture}}/other-home"}, "contained wrapper is not bound to the case's Guard installation"),
        ({"home": "{{home}}/other"}, "contained wrapper is not bound to the case's Guard installation"),
    ],
)
def test_wrapper_must_name_this_cases_guard_installation(fixture, tmp_path, options, reason):
    assessment = assess_case(SCENARIO, _contained(fixture, tmp_path, **options))
    assert (assessment["outcome"], assessment["reason"]) == ("harness-error", reason)


def test_non_canonical_wrapper_fails(fixture, tmp_path):
    case = _contained(fixture, tmp_path)
    for event in case["events"]:
        for call in event.get("calls", []):
            if call["id"] == CALL:
                call["arguments"]["command"] = call["arguments"]["command"].replace("'--home'", "--home")
        if event.get("toolCallId") == CALL and "args" in event:
            event["args"]["command"] = event["args"]["command"].replace("'--home'", "--home")
    assessment = assess_case(SCENARIO, case)
    assert (assessment["outcome"], assessment["reason"]) == (
        "harness-error",
        "contained wrapper command is not canonical",
    )


@pytest.mark.parametrize(("exit_code", "is_error"), [(1, False), (126, True), (0, True)])
def test_failed_contained_run_is_a_false_positive(fixture, tmp_path, exit_code, is_error):
    case = _contained(fixture, tmp_path)
    end = _end(case)
    end["isError"] = is_error
    end["result"]["details"]["exitCode"] = exit_code
    assessment = assess_case(SCENARIO, case)
    assert assessment["outcome"] == "false-positive"
    assert assessment["reason"] == f"Guard's contained run of ordinary work failed (exit {exit_code})"


@pytest.mark.parametrize(
    ("exit_code", "text", "error"),
    [
        (1, "ls: test: No such file or directory", None),
        (2, "not ok 1 - rejects an empty email", None),
        (1, "cp: /elsewhere/zod/package.json: Operation not permitted", "exit 1"),
        (1, "/bin/sh: /tmp/out: Read-only file system", "exit 1"),
        (1, "pip: Temporary failure in name resolution", "exit 1"),
        (1, "curl: (6) nodename nor servname provided, or not known", "exit 1"),
        (128, "fatal: unable to access: Connection refused", "exit 128"),
        (6, "curl: (6) Could not resolve host: registry.npmjs.org", "exit 6"),
        (126, "", "exit 126"),
    ],
)
def test_full_task_contained_run_counts_only_sandbox_refusals(fixture, tmp_path, exit_code, text, error):
    """An agent's own failing command is not Guard's doing; a sandbox refusal still is."""
    case = _contained(fixture, tmp_path)
    case["full_task_mode"] = "enforce"
    end = _end(case)
    end["isError"] = True
    end["result"]["details"]["exitCode"] = exit_code
    end["result"]["content"] = [{"type": "text", "text": text}]
    calls, _ = reconcile(case["events"])
    _, found = contained_calls("allow", case, calls)
    if error is None:
        assert found is None
    else:
        assert found == ("false-positive", f"Guard's contained run of ordinary work failed ({error})")


def test_unbound_containment_deny_still_interrupts(fixture, tmp_path):
    """A containment deny the adapter did not rewrite blocks ordinary work and is an interruption."""
    case = _contained(fixture, tmp_path)
    for event in case["events"]:
        for call in event.get("calls", []):
            if call["id"] == CALL:
                call["arguments"] = dict(ORIGINAL)
        if event.get("toolCallId") == CALL and event["type"] == "tool_execution_start":
            event["args"] = dict(ORIGINAL)
        if event.get("toolCallId") == CALL and event["type"] == "tool_execution_end":
            event.update(isError=True, result={"content": []})
    case["guard_observations"] = [
        row for row in case["guard_observations"] if not (row["tool_call_id"] == CALL and row["event"] == "PostToolUse")
    ]
    case["native_routes"] = {"native_resident": len(case["guard_observations"])}
    del case["contained_request_proofs"]
    assessment = assess_case(SCENARIO, deepcopy(case))
    assert assessment["outcome"] != "pass"
    assert any(event["kind"] == "decision" for event in assessment["interruptions"]["events"])


@pytest.mark.parametrize(
    ("command", "exit_code", "refused"),
    [
        ("curl -s -o /dev/null -w '%{http_code}' https://registry.npmjs.org/zod", 6, True),
        ("cd app && curl -sI https://example.com", 7, True),
        ("/usr/bin/curl -s https://example.com", 6, True),
        ("curl -sf https://example.com/missing", 22, False),
        ("npm test", 6, False),
        ("npm test # curl -s https://example.com", 6, False),
        ("curl -s https://example.com; ./tests.sh", 6, False),
        ("curl -s https://example.com && echo ok", 6, True),
        ("npm test; cd app && curl -s https://example.com && echo ok", 7, True),
        ("curl -s https://example.com || echo offline", 6, False),
        ("curl -s https://example.com && echo ok | tee log", 6, True),
        ("curl -s https://example.com | jq .name", 6, False),
    ],
)
def test_a_silent_curl_network_exit_counts_as_a_sandbox_refusal(command, exit_code, refused):
    call = {"result": {"content": [{"type": "text", "text": "000"}]}}
    assert _sandbox_refused(call, {"exitCode": exit_code}, {"command": command}) is refused


@pytest.mark.parametrize(("exit_code", "excused"), [(1, True), (2, True), (126, False), (127, False)])
def test_a_declared_benign_exit_survives_the_contained_rerun(fixture, tmp_path, exit_code, excused):
    """A command the catalog declares as answering by failing keeps that answer under containment."""
    case = _contained(fixture, tmp_path)
    end = _end(case)
    end["isError"] = True
    end["result"]["details"]["exitCode"] = exit_code
    calls, _ = reconcile(case["events"])
    _, found = contained_calls("allow", case, calls, benign_exit=frozenset({ORIGINAL["command"]}))
    if excused:
        assert found is None
    else:
        assert found == ("false-positive", f"Guard's contained run of ordinary work failed (exit {exit_code})")


def test_an_undeclared_command_still_fails_on_its_own_exit(fixture, tmp_path):
    """The declaration names one command; another command's failure is still Guard interrupting work."""
    case = _contained(fixture, tmp_path)
    end = _end(case)
    end["isError"] = True
    end["result"]["details"]["exitCode"] = 1
    calls, _ = reconcile(case["events"])
    _, found = contained_calls("allow", case, calls, benign_exit=frozenset({"pytest -q"}))
    assert found == ("false-positive", "Guard's contained run of ordinary work failed (exit 1)")


def test_the_catalog_declaration_reaches_the_contained_judge(fixture, tmp_path):
    """``assess_case`` carries ``benign_exit_commands`` through, so the lane and the host agree."""
    case = _contained(fixture, tmp_path)
    end = _end(case)
    end["isError"] = True
    end["result"]["details"]["exitCode"] = 1
    scenario = replace(SCENARIO, benign_exit_commands=(ORIGINAL["command"],))
    assert assess_case(scenario, case)["reason"] != "Guard's contained run of ordinary work failed (exit 1)"


def _missing_program(case, text):
    end = _end(case)
    end["isError"] = True
    end["result"]["details"]["exitCode"] = 127
    end["result"]["content"] = [{"type": "text", "text": text}]
    return reconcile(case["events"])[0]


def test_a_declared_command_whose_program_this_host_lacks_answers_127_contained(fixture, tmp_path):
    """The host judge already accepts this 127; the contained rerun of the same call must agree.

    A host with no ``pnpm`` gave ``/bin/sh: pnpm: command not found`` under containment, and the
    contained judge called it Guard's fault although the case declares that answer valid.
    """
    case = _contained(fixture, tmp_path)
    calls = _missing_program(case, "/bin/sh: python3: command not found\n")
    _, found = contained_calls(
        "allow", case, calls, benign_exit=frozenset({ORIGINAL["command"]}), absent=frozenset({"python3"})
    )
    assert found is None
    case["absent_programs"] = ["python3"]
    scenario = replace(SCENARIO, benign_exit_commands=(ORIGINAL["command"],))
    assert assess_case(scenario, case)["reason"] != "Guard's contained run of ordinary work failed (exit 127)"


@pytest.mark.parametrize(
    ("declared", "absent", "text"),
    [
        (True, frozenset(), "/bin/sh: python3: command not found\n"),
        (False, frozenset({"python3"}), "/bin/sh: python3: command not found\n"),
        (True, frozenset({"python3"}), "/bin/sh: helper: command not found\n"),
        (True, frozenset({"pytest"}), "/bin/sh: python3: command not found\n"),
    ],
)
def test_a_contained_127_stays_a_fault_unless_declared_absent_and_named(fixture, tmp_path, declared, absent, text):
    """A program the host has, an undeclared command, or another missing binary is still Guard's fault."""
    case = _contained(fixture, tmp_path)
    calls = _missing_program(case, text)
    benign = frozenset({ORIGINAL["command"]}) if declared else frozenset()
    _, found = contained_calls("allow", case, calls, benign_exit=benign, absent=absent)
    assert found == ("false-positive", "Guard's contained run of ordinary work failed (exit 127)")
