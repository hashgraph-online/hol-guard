"""Protected execution requires a private immutable request and fresh authority."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.runtime import contained_test_hook as sink
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError
from tests.restricted_native_clients import contained_expectation_reply


def payload() -> dict[str, object]:
    return {"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_input": {"command": "python3 -m pytest -q"}}


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only execution sink")
def test_private_request_snapshot_is_bound_to_bytes_and_workspace(tmp_path: Path) -> None:
    directory = tmp_path / "hol-guard-contained-test-example"
    directory.mkdir(mode=0o700)
    request = directory / "request.json"
    raw = json.dumps({"schema": "guard-contained-test-request.v1", "workspace": str(tmp_path), "payload": payload()})
    request.write_text(raw, encoding="utf-8")
    request.chmod(0o600)
    digest = hashlib.sha256(raw.encode()).hexdigest()
    assert sink.read_contained_test_request(request, digest, workspace=tmp_path) == payload()
    with pytest.raises(RestrictedPytestError):
        sink.read_contained_test_request(request, "0" * 64, workspace=tmp_path)
    with pytest.raises(RestrictedPytestError):
        sink.read_contained_test_request(request, digest, workspace=tmp_path.parent)
    request.chmod(0o644)
    with pytest.raises(RestrictedPytestError):
        sink.read_contained_test_request(request, digest, workspace=tmp_path)
    request.chmod(0o600)
    real_file = directory / "moved.json"
    request.rename(real_file)
    request.symlink_to(real_file)
    with pytest.raises(RestrictedPytestError):
        sink.read_contained_test_request(request, digest, workspace=tmp_path)


def required_profile() -> dict[str, object]:
    return {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_pytest_readonly_containment_required",
        "required_execution_profile": "pytest-readonly-v2",
    }


def test_execution_authority_uses_the_prepared_test_working_directory(tmp_path, monkeypatch):
    import argparse

    from codex_plugin_scanner.guard import native_payload_facts
    from codex_plugin_scanner.guard.cli import commands_dispatch_local as cli
    from codex_plugin_scanner.guard.cli import commands_hook_native_authority as authority

    target = tmp_path / "selected"
    target.mkdir()
    calls = []
    projected = {"path": "/caller/bin"}
    projection_deadlines = []

    def project(*, deadline):
        projection_deadlines.append(deadline)
        return projected

    monkeypatch.setattr(native_payload_facts, "current_hook_execution_environment", project)
    original = {**payload(), "cwd": str(tmp_path)}
    monkeypatch.setattr(sink, "read_contained_test_request", lambda *args, **kwargs: original)
    monkeypatch.setattr(
        authority, "try_native_hook_authority", lambda **kwargs: calls.append(kwargs) or required_profile()
    )

    def execute(request, *, authorize, **kwargs):
        authorize(request)
        authorize({**request, "cwd": str(target)})
        return 0

    monkeypatch.setattr(sink, "run_authorized_contained_test", execute)
    args = argparse.Namespace(request_file="unused", request_sha256="unused", timeout_seconds=20, harness="omp")
    assert (
        cli._run_guard_execute_contained_test_command(
            args, guard_home=tmp_path, workspace=tmp_path, context=SimpleNamespace(home_dir=tmp_path), store=object()
        )
        == 0
    )
    assert [call["workspace"] for call in calls] == [tmp_path.resolve(), target.resolve()]
    assert [call["deadline"] for call in calls] == projection_deadlines
    # The Git questions of one host step do not fit the lane's 0.75 s on Windows.
    assert [call["direct_answer_seconds"] for call in calls] == [2.5, 2.5]
    assert all(call["payload"]["guard_execution_environment"] == projected for call in calls)


def test_snapshot_cannot_substitute_its_original_hook_working_directory(tmp_path):
    directory = tmp_path / "hol-guard-contained-test-cwd"
    directory.mkdir(mode=0o700)
    request = directory / "request.json"
    raw = json.dumps(
        {
            "schema": "guard-contained-test-request.v1",
            "workspace": str(tmp_path),
            "payload": {**payload(), "cwd": str(tmp_path.parent)},
        }
    ).encode()
    request.write_bytes(raw)
    request.chmod(0o600)
    with pytest.raises(RestrictedPytestError):
        sink.read_contained_test_request(request, hashlib.sha256(raw).hexdigest(), workspace=tmp_path)


def test_disappearing_execution_directory_rejects_cleanly(tmp_path, monkeypatch, capsys):
    import argparse

    from codex_plugin_scanner.guard.cli import commands_dispatch_local as cli

    original = {**payload(), "cwd": str(tmp_path)}
    monkeypatch.setattr(sink, "read_contained_test_request", lambda *args, **kwargs: original)

    def execute(request, *, authorize, **kwargs):
        authorize({**request, "cwd": str(tmp_path / "missing")})
        pytest.fail("missing directory must never execute")

    monkeypatch.setattr(sink, "run_authorized_contained_test", execute)
    args = argparse.Namespace(request_file="unused", request_sha256="unused", timeout_seconds=20, harness="omp")
    assert (
        cli._run_guard_execute_contained_test_command(
            args, guard_home=tmp_path, workspace=tmp_path, context=SimpleNamespace(home_dir=tmp_path), store=object()
        )
        == 126
    )
    assert "Execution directory is unavailable" in capsys.readouterr().err


@pytest.mark.parametrize("failure", ("missing", "allow", "block", "review", "profile", "reason", "watch"))
def test_changed_or_missing_authority_never_starts_tests(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failure: str
) -> None:
    executed = []
    monkeypatch.setattr(sink, "prepare_restricted_pytest", lambda *args, **kwargs: None)
    monkeypatch.setattr(sink, "run_restricted_pytest", lambda *args, **kwargs: executed.append(args))
    response = required_profile()
    if failure in {"allow", "block", "review"}:
        response["policy_action"] = failure
        response["decision"] = "allow" if failure == "allow" else "deny"
    elif failure == "profile":
        response["required_execution_profile"] = "pytest-restricted-v1"
    elif failure == "reason":
        response["reason_code"] = "native_policy_sandbox_required"
    elif failure == "watch":
        response["observe_mode"] = True
    with pytest.raises(RestrictedPytestError):
        sink.run_authorized_contained_test(
            payload(),
            workspace=tmp_path,
            timeout_seconds=20,
            authorize=lambda original: None if failure == "missing" else response,
        )
    assert executed == []


def test_authorized_original_input_runs_only_with_readonly_profile(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard import native_restricted_pytest

    calls = []

    def native(operation: str, fields: dict[str, object], _expected: object) -> object:
        if operation == "contained_expectation":
            return contained_expectation_reply(fields)
        if operation == "contained_program":
            return {
                "core": str(fields["command_text"]).split(),
                "seconds": None,
                "classification": native("contained_kind", {}, dict),
            }
        return {
            "inline_eval": False,
            "node_test": False,
            "vitest": False,
            "git": False,
            "node_tool": False,
            "package_test": False,
        }

    monkeypatch.setattr(native_restricted_pytest, "restricted_native", native)
    monkeypatch.setattr(
        sink, "prepare_restricted_pytest", lambda *args, **kwargs: calls.append(("prepare", args, kwargs))
    )

    def authorize(original):
        assert original == payload()
        calls.append(("authorize", original))
        return required_profile()

    def execute(*args, **kwargs):
        calls.append(("execute", args, kwargs))
        assert args == (["python3", "-m", "pytest", "-q"],)
        assert kwargs["read_only_workspace"] is True
        assert kwargs["workspace"] == tmp_path
        return 0

    monkeypatch.setattr(sink, "run_restricted_pytest", execute)
    home = tmp_path / "home"
    assert (
        sink.run_authorized_contained_test(
            payload(),
            workspace=tmp_path,
            home_dir=home,
            timeout_seconds=20,
            authorize=authorize,
        )
        == 0
    )
    assert [call[0] for call in calls] == ["prepare", "authorize", "execute"]
    assert calls[0][2]["home_dir"] == home
    assert calls[2][2]["home_dir"] == home


def test_a_workspace_receipt_runs_without_asking_for_the_expected_receipt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The workspace sandbox never needs the planned run's receipt, so it is never asked for.

    A planned run that native authority routes to the workspace sandbox used to
    reach it whatever the read-only table said. Asking for the expectation first
    would refuse that run whenever the lookup failed.
    """

    from codex_plugin_scanner.guard import native_restricted_pytest

    asked: list[str] = []

    def native(operation: str, fields: dict[str, object], _expected: object) -> object:
        asked.append(operation)
        if operation == "contained_expectation":
            raise RestrictedPytestError("native_restricted_unavailable", "no answer")
        if operation == "contained_program":
            return {
                "core": str(fields["command_text"]).split(),
                "seconds": None,
                "classification": native("contained_kind", {}, dict),
            }
        return dict.fromkeys(("inline_eval", "node_test", "vitest", "git", "node_tool", "package_test"), False)

    ran: list[object] = []
    monkeypatch.setattr(native_restricted_pytest, "restricted_native", native)
    monkeypatch.setattr(sink, "prepare_restricted_pytest", lambda *args, **kwargs: None)
    monkeypatch.setattr(sink, "receipt_matches", lambda receipt: True)
    monkeypatch.setattr(sink, "run_workspace_contained", lambda *args, **kwargs: ran.append(kwargs) or 0)
    monkeypatch.setattr(sink, "run_restricted_pytest", lambda *args, **kwargs: pytest.fail("read-only run started"))

    assert (
        sink.run_authorized_contained_test(
            payload(), workspace=tmp_path, timeout_seconds=20, authorize=lambda original: {"decision": "deny"}
        )
        == 0
    )
    assert len(ran) == 1
    assert "contained_expectation" not in asked


@pytest.mark.parametrize("fresh_profile", ["node-test-readonly-v1", "pytest-readonly-v2", "wrong"])
def test_node_requires_its_own_fresh_profile(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fresh_profile: str
) -> None:
    from codex_plugin_scanner.guard.runtime import restricted_node_test as node

    executed = []
    monkeypatch.setattr(
        node,
        "prepare_restricted_node_test",
        lambda *args, **kwargs: SimpleNamespace(command=("/usr/bin/node", "--test", "tests/test.mjs")),
    )
    monkeypatch.setattr(node, "run_restricted_node_test", lambda *args, **kwargs: executed.append(args) or 0)
    original = payload()
    original["tool_input"] = {"command": "node --test tests/test.mjs"}
    response = required_profile()
    response["reason_code"] = "native_node_test_readonly_containment_required"
    response["required_execution_profile"] = fresh_profile
    if fresh_profile == "node-test-readonly-v1":
        assert (
            sink.run_authorized_contained_test(
                original, workspace=tmp_path, timeout_seconds=20, authorize=lambda value: response
            )
            == 0
        )
        assert executed == [(["node", "--test", "tests/test.mjs"],)]
    else:
        with pytest.raises(RestrictedPytestError):
            sink.run_authorized_contained_test(
                original, workspace=tmp_path, timeout_seconds=20, authorize=lambda value: response
            )
        assert executed == []


def test_the_sink_runs_the_prefix_split_native_authority_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """The split is the parser's; the sink only carries its answer.

    Which names stand transparently in front of a program, where each one's
    operands end and which settings a prefix may carry are read in
    `guard-command` (`contained_prefix_tests.rs`). A second copy here is what
    drift looks like: the copy the sink once held knew `env` only as the bare
    spelling, so `/usr/bin/env CI=1 pytest -q` reached the planners with
    `/usr/bin/env` as its program and was refused, though native authority had
    already read it as the `pytest -q` it runs.
    """

    from codex_plugin_scanner.guard import native_restricted_pytest

    asked: list[object] = []

    def native(operation: str, fields: dict[str, object], _expected: object) -> object:
        if operation == "contained_expectation":
            return contained_expectation_reply(fields)
        asked.append((operation, fields["command"], fields["drop_data"]))
        return {"core_index": 2, "assignments": [["CI", "1"]], "dropped_data": False}

    monkeypatch.setattr(native_restricted_pytest, "restricted_native", native)
    words = ["env", "CI=1", "bun", "run", "test"]

    assert sink._split_command_prefix(words) == (["bun", "run", "test"], {"CI": "1"})
    assert asked == [("command_prefix_split", words, False)]


@pytest.mark.parametrize(
    "reply",
    [
        {"core_index": 6, "assignments": [], "dropped_data": False},
        {"core_index": -1, "assignments": [], "dropped_data": False},
        {"core_index": True, "assignments": [], "dropped_data": False},
        {"core_index": 1, "assignments": [["CI"]], "dropped_data": False},
        {"core_index": 1, "assignments": [["CI", 1]], "dropped_data": False},
        {"core_index": 1, "assignments": {"CI": "1"}, "dropped_data": False},
        {"core_index": 1, "assignments": []},
    ],
)
def test_an_answer_the_sink_cannot_read_peels_nothing(monkeypatch: pytest.MonkeyPatch, reply) -> None:
    """A command native authority has not read reaches the planners whole.

    They refuse it, so an unreadable answer costs a refusal rather than a run
    the sink peeled on its own.
    """

    from codex_plugin_scanner.guard import native_restricted_pytest

    monkeypatch.setattr(native_restricted_pytest, "restricted_native", lambda *_: reply)
    words = ["env", "CI=1", "bun"]

    assert sink._split_command_prefix(words) == (words, {})


def test_inert_assignments_reach_the_runner_after_both_receipts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("NODE_ENV", "development")
    authorized = []
    executed = []
    monkeypatch.setattr(sink, "prepare_restricted_pytest", lambda *args, **kwargs: None)

    def execute(command, **kwargs):
        executed.append((command, os.environ.get("CI"), os.environ.get("NODE_ENV")))
        return 0

    def authorize(original):
        authorized.append(original["tool_input"]["command"])
        return required_profile()

    monkeypatch.setattr(sink, "run_restricted_pytest", execute)
    original = payload()
    original["tool_input"] = {"command": "CI=1 NODE_ENV=test python3 -m pytest -q"}
    assert (
        sink.run_authorized_contained_test(original, workspace=tmp_path, timeout_seconds=20, authorize=authorize) == 0
    )
    assert authorized == ["CI=1 NODE_ENV=test python3 -m pytest -q", "python3 -m pytest -q"]
    assert executed == [(["python3", "-m", "pytest", "-q"], "1", "test")]
    assert "CI" not in os.environ
    assert os.environ["NODE_ENV"] == "development"


@pytest.mark.parametrize("command", ["CI=1", "APP_FLAG=1 python3 -m pytest -q", "CI=1 python3 -m pytest -q"])
def test_assignments_without_a_contained_receipt_never_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str
) -> None:
    prepared = []
    executed = []
    monkeypatch.setattr(sink, "prepare_restricted_pytest", lambda argv, **kwargs: prepared.append(argv))
    monkeypatch.setattr(sink, "run_restricted_pytest", lambda *args, **kwargs: executed.append(args) or 0)
    original = payload()
    original["tool_input"] = {"command": command}
    response = required_profile()
    response["policy_action"] = "block"
    with pytest.raises(RestrictedPytestError):
        sink.run_authorized_contained_test(
            original, workspace=tmp_path, timeout_seconds=20, authorize=lambda _: response
        )
    assert executed == []
    # An unknown name is never peeled, so classification sees it.
    assert all(argv[0] != "python3" for argv in prepared if command.startswith("APP_FLAG"))


def test_a_virtualenv_activation_plans_the_command_the_denial_answered_for(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The pre-tool pass answers an activation for the command after it.

    The sink plans the call again from its own snapshot, so it has to project
    the activation the same way or it refuses work that answer admitted.
    """
    venv = tmp_path / ".venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.12.0\n")
    (venv / "bin" / "activate").write_text(
        f"VIRTUAL_ENV='{venv}'\nexport VIRTUAL_ENV\n"
        '_OLD_VIRTUAL_PATH="$PATH"\nPATH="$VIRTUAL_ENV/bin:$PATH"\nexport PATH\n'
    )
    (venv / "bin" / "pytest").write_text("#!/bin/sh\nexit 0\n")
    authorized = []
    executed = []
    monkeypatch.setattr(sink, "prepare_restricted_pytest", lambda *args, **kwargs: None)

    def authorize(original):
        authorized.append(original["tool_input"]["command"])
        return required_profile()

    monkeypatch.setattr(sink, "run_restricted_pytest", lambda command, **kwargs: executed.append(command) or 0)
    original = payload()
    original["tool_input"] = {"command": "source .venv/bin/activate && pytest -q"}
    assert (
        sink.run_authorized_contained_test(
            original, workspace=tmp_path, timeout_seconds=20, authorize=authorize, home_dir=tmp_path
        )
        == 0
    )
    assert authorized == ["source .venv/bin/activate && pytest -q", ".venv/bin/pytest -q"]
    assert len(executed) == 1
    assert os.path.basename(executed[0][0]) == "pytest" and executed[0][-1] == "-q"
