"""A command that creates a linked worktree and runs checks in it runs each part as proven."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime import contained_test_hook, contained_worktree_add, host_steps
from codex_plugin_scanner.guard.runtime import restricted_workspace as workspace_sink
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError
from tests.restricted_native_clients import chain_reason, stub_receipt_routes
from tests.test_guard_restricted_workspace import payload, receipt

ADD = "git worktree add --detach ../app-fix HEAD"
ENTERED = "cd ../app-fix && npm test"
COMMAND = f"{ADD} && {ENTERED}"


def chain_receipt(**changes: object) -> dict[str, object]:
    return receipt(reason=chain_reason("contained_worktree_add"), **changes)


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """`tmp_path/org/app` on `main`, one commit deep, under a private HOME."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for name in (
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_CONFIG_GLOBAL",
        "GIT_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_WORK_TREE",
        "XDG_CONFIG_HOME",
    ):
        monkeypatch.delenv(name, raising=False)
    primary = tmp_path / "org" / "app"
    primary.mkdir(parents=True)
    (primary / "index.js").write_text("console.log('app')\n", encoding="utf-8")
    for arguments in (
        ["init", "-q", "-b", "main"],
        ["add", "."],
        ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"],
    ):
        subprocess.run(["git", "-C", str(primary), *arguments], check=True)
    return primary


SHELL = ["/bin/bash", "--posix", "-c"] if sys.platform == "linux" else ["/bin/sh", "-c"]


def run_chain(
    monkeypatch: pytest.MonkeyPatch,
    workspace: Path,
    *,
    split: object = None,
    chain: dict[str, object] | None = None,
    add_verdict: dict[str, object] | None = None,
    rest: object = 0,
    entered: str = ENTERED,
    rest_verdict: dict[str, object] | None = None,
    shell: Callable[[], list[str]] | None = None,
) -> tuple[int, list[str], list[dict[str, object]]]:
    """Route the chain through the workspace sink; return its exit, authorizations and rest calls."""
    stub_receipt_routes(monkeypatch)
    asked: list[str] = []
    rested: list[dict[str, object]] = []
    # Rust reads the checkout out of the chain; the sink only takes it from there.
    native = {"add": ADD, "entered": entered, "checkout": str(workspace.parent / "app-fix")}
    answer = {"worktree_add": native} if split is None else split
    monkeypatch.setattr(contained_worktree_add, "native_contained_wrapper_plan", lambda command, **kwargs: answer)
    monkeypatch.setattr(contained_worktree_add, "sandbox_shell", shell or (lambda: list(SHELL)))

    def authorize(request: dict[str, object]) -> dict[str, object]:
        command = request["tool_input"]["command"]  # type: ignore[index]
        asked.append(command)
        if command == ADD:
            return add_verdict or {"decision": "allow", "policy_action": "allow"}
        if command == entered:
            return rest_verdict or receipt()
        return chain or chain_receipt()

    def run_rest(request: dict[str, object], **kwargs: object) -> int:
        rested.append({"command": request["tool_input"]["command"], **kwargs})  # type: ignore[index]
        if isinstance(rest, Exception):
            raise rest
        return int(rest)  # type: ignore[call-overload]

    monkeypatch.setattr(contained_test_hook, "run_authorized_contained_test", run_rest)
    exit_code = workspace_sink.run_workspace_contained(
        payload(f"{ADD} && {entered}"),
        workspace=workspace,
        cwd=workspace,
        authorize=authorize,
        first_receipt=chain_receipt(),
        home_dir=workspace.parents[1],
        timeout_seconds=30,
    )
    return exit_code, asked, rested


def test_the_proven_add_runs_then_the_rest_is_judged_in_the_checkout(
    monkeypatch: pytest.MonkeyPatch, repository: Path
) -> None:
    exit_code, asked, rested = run_chain(monkeypatch, repository)
    assert exit_code == 0
    # The chain keeps its receipt, the add is proven again on its own, and
    # the rest is judged once more against the new checkout.
    assert asked == [COMMAND, ADD, ENTERED]
    assert (repository.parent / "app-fix" / "index.js").is_file()
    assert [call["command"] for call in rested] == [ENTERED]
    assert rested[0]["workspace"] == repository
    assert rested[0]["cwd"] == repository


@pytest.mark.parametrize(
    "verdict",
    [
        {"decision": "deny", "policy_action": "review"},
        {"decision": "allow", "policy_action": "allow", "observe_mode": True},
        {"decision": "deny", "policy_action": "sandbox-required"},
    ],
)
def test_an_add_that_no_longer_passes_creates_nothing(
    monkeypatch: pytest.MonkeyPatch, repository: Path, verdict: dict[str, object]
) -> None:
    with pytest.raises(RestrictedPytestError):
        run_chain(monkeypatch, repository, add_verdict=verdict)
    assert not (repository.parent / "app-fix").exists()


@pytest.mark.parametrize(
    ("split", "chain"),
    [
        # A resident too old to split the chain.
        ({}, None),
        ({"worktree_add": {"add": ADD}}, None),
        # Rust named no checkout, so the sink has nothing it could keep out of the run.
        ({"worktree_add": {"add": ADD, "entered": ENTERED}}, None),
        ({"worktree_add": {"add": ADD, "entered": ENTERED, "checkout": ""}}, None),
        # The chain's evidence changed after it was routed here.
        (None, chain_receipt(command_binding_digest="b" * 64)),
        (None, receipt()),
        (None, chain_receipt(observe_mode=True)),
    ],
)
def test_a_chain_that_no_longer_splits_the_same_way_creates_nothing(
    monkeypatch: pytest.MonkeyPatch, repository: Path, split: object, chain: dict[str, object] | None
) -> None:
    with pytest.raises(RestrictedPytestError):
        run_chain(monkeypatch, repository, split=split, chain=chain)
    assert not (repository.parent / "app-fix").exists()


@pytest.mark.parametrize(("check", "expected"), [("test -f index.js", 0), ("test -f missing.js", 1)])
def test_a_rest_that_passes_on_its_own_runs_directly_in_the_checkout(
    monkeypatch: pytest.MonkeyPatch, repository: Path, check: str, expected: int
) -> None:
    allowed = {"decision": "allow", "policy_action": "allow"}
    exit_code, _, rested = run_chain(monkeypatch, repository, entered=f"cd ../app-fix && {check}", rest_verdict=allowed)
    assert exit_code == expected
    assert rested == []


def test_a_failed_add_never_reaches_the_rest(monkeypatch: pytest.MonkeyPatch, repository: Path) -> None:
    occupied = repository.parent / "app-fix"
    occupied.mkdir()
    (occupied / "keep.txt").write_text("keep\n", encoding="utf-8")
    exit_code, _, rested = run_chain(monkeypatch, repository)
    assert exit_code != 0
    assert rested == []
    assert (occupied / "keep.txt").read_text(encoding="utf-8") == "keep\n"


def test_a_rest_that_is_refused_says_the_worktree_exists(monkeypatch: pytest.MonkeyPatch, repository: Path) -> None:
    refused = RestrictedPytestError("contained_run_authorization_failed", "Guard refused the checks.")
    with pytest.raises(RestrictedPytestError) as caught:
        run_chain(monkeypatch, repository, rest=refused)
    assert caught.value.reason_code == "contained_run_authorization_failed"
    assert "worktree was created" in str(caught.value)
    assert ENTERED in str(caught.value)


def test_after_creation_a_lost_host_answer_reports_only_the_remaining_command(
    monkeypatch: pytest.MonkeyPatch, repository: Path
) -> None:
    checkout = repository.parent / "app-fix"
    original = contained_worktree_add.workspace_evidence

    def evidence(role: str, response: object, *, first: Mapping[str, object] | None = None) -> str:
        if role == "host" and checkout.is_dir():
            raise RestrictedPytestError("contained_run_authorization_failed", "No answer.", exit_code=126)
        return original(role, response, first=first)

    monkeypatch.setattr(contained_worktree_add, "workspace_evidence", evidence)
    with pytest.raises(RestrictedPytestError, match="worktree was created") as caught:
        run_chain(monkeypatch, repository)
    assert checkout.is_dir()
    assert caught.value.exit_code == 126
    assert ENTERED in str(caught.value)
    assert ADD not in str(caught.value)


def test_the_checkout_comes_from_the_native_answer(monkeypatch: pytest.MonkeyPatch, repository: Path) -> None:
    """The sink keeps the directory Rust named out of the add, wherever it sits."""
    elsewhere = repository.parent.parent / "elsewhere"
    split = {"worktree_add": {"add": ADD, "entered": ENTERED, "checkout": str(elsewhere)}}
    excluded: list[object] = []
    real = contained_worktree_add.run_on_host

    def record(command: str, **kwargs: object) -> int:
        excluded.append(kwargs.get("excluded"))
        return real(command, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(contained_worktree_add, "run_on_host", record)
    exit_code, _, _ = run_chain(monkeypatch, repository, split=split)
    assert exit_code == 0
    assert excluded[0] == (elsewhere,)


def test_host_steps_skip_the_new_checkout_on_path_and_find_git_from_the_checkout(
    monkeypatch: pytest.MonkeyPatch, repository: Path
) -> None:
    checkout = repository.parent / "app-fix"
    planted = checkout / "bin"
    monkeypatch.setenv("PATH", f"{planted}{os.pathsep}{os.environ['PATH']}")
    # A repository location the agent inherited must not redirect Git.
    monkeypatch.setenv("GIT_DIR", str(repository.parent / "elsewhere.git"))
    allowed = {"decision": "allow", "policy_action": "allow"}
    check = 'git rev-parse --is-inside-work-tree >/dev/null && case ":$PATH:" in *app-fix*) exit 3;; esac'
    exit_code, _, rested = run_chain(monkeypatch, repository, entered=f"cd ../app-fix && {check}", rest_verdict=allowed)
    assert exit_code == 0
    assert rested == []


def test_the_shell_of_a_host_step_is_the_sandboxs_own(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []

    def native(operation: str, fields: dict[str, object], expected: object) -> object:
        asked.append(operation)
        return ["/usr/bin/bash", "--posix", "-c"]

    monkeypatch.setattr(contained_worktree_add, "restricted_native", native)
    monkeypatch.setattr(contained_worktree_add.sys, "platform", "darwin")
    assert contained_worktree_add.sandbox_shell() == ["/bin/sh", "-c"]
    assert asked == []
    monkeypatch.setattr(contained_worktree_add.sys, "platform", "linux")
    assert contained_worktree_add.sandbox_shell() == ["/usr/bin/bash", "--posix", "-c"]
    assert asked == ["workspace_shell"]


def test_without_a_trusted_shell_the_add_does_not_run(monkeypatch: pytest.MonkeyPatch, repository: Path) -> None:
    def missing() -> list[str]:
        raise RestrictedPytestError("pytest_restricted_sandbox_unavailable", "No trusted shell is available.")

    ran: list[object] = []
    monkeypatch.setattr(contained_worktree_add, "run_on_host", lambda *args, **kwargs: ran.append(args) or 0)
    with pytest.raises(RestrictedPytestError):
        run_chain(monkeypatch, repository, shell=missing)
    assert ran == []


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_a_host_step_on_linux_takes_no_exported_function(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, platform: str
) -> None:
    started: list[dict[str, str]] = []

    class Done:
        pid = 0

        def __init__(self, argv: list[str], **kwargs: object) -> None:
            started.append(kwargs["env"])  # type: ignore[arg-type]

        def wait(self, timeout: int) -> int:
            return 0

    exported = {"BASH_FUNC_git%%": "() { :; }", "SHELLOPTS": "xtrace", "BASHOPTS": "extglob"}
    for name, value in exported.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(host_steps.subprocess, "Popen", Done)
    monkeypatch.setattr(host_steps.sys, "platform", platform)
    host_steps.run_on_host(
        "git status",
        shell=SHELL,
        cwd=tmp_path,
        workspace=tmp_path,
        timeout_seconds=5,
        merge_stderr=False,
        label="The step",
    )
    kept = {} if platform == "linux" else exported
    assert {name: value for name, value in started[0].items() if name in exported} == kept
