"""A chain of checks and Git steps runs the checks contained, then the proven steps."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime import restricted_workspace as workspace_sink
from codex_plugin_scanner.guard.runtime import restricted_workspace_git_links as git_links
from codex_plugin_scanner.guard.runtime.host_steps import outside_search_path
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError
from tests.restricted_native_clients import chain_reason, git_links_reply, stub_receipt_routes
from tests.test_guard_restricted_workspace import payload, plan, receipt


@pytest.fixture(autouse=True)
def macos_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(workspace_sink, "_host_backend", lambda: "macos-seatbelt")


_RUST_ROOT = Path(__file__).resolve().parents[1] / "rust/crates"


def test_both_contained_reasons_say_what_runs_contained_and_what_runs_directly() -> None:
    source = (_RUST_ROOT / "guard-command/src/pretool/workspace_contained.rs").read_text(encoding="utf-8")
    body = source.split("result.reason = concat!(", 1)[1].split("\n    )\n    .into();", 1)[0]
    plain = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', body))
    for text in (plain, chain_reason("contained_publish")):
        assert "no PTY or Docker socket" in text
        assert "children of an interpreter" in text
        assert "only the workspace, $TMPDIR and a private scratch $HOME" in text
        assert "directly, outside the sandbox" in text
        assert "http" not in text
        assert "approv" not in text.lower()


PUBLISH_COMMAND = "npm test && git init -q && git status --short"
PUBLISH_SUFFIX = "git init -q && git status --short"


def publish_receipt(**changes: object) -> dict[str, object]:
    return receipt(reason=chain_reason("contained_publish"), **changes)


def run_publish(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    published: dict[str, object],
    *,
    checks_exit: int = 0,
    suffix_verdict: dict[str, object] | None = None,
    first: dict[str, object] | None = None,
    check_after: str | None = None,
) -> tuple[int, list[str], list[object]]:
    """Run the publish chain with a fake sandbox; return its exit, launches and authorizations."""
    launched: list[str] = []
    asked: list[object] = []
    stub_receipt_routes(monkeypatch, base_plan=True)

    def check(operation: str, fields: dict[str, object], expected: type) -> object:
        if operation == "git_data_links_settle" and check_after is not None:
            raise RestrictedPytestError("pytest_restricted_sandbox_unavailable", check_after)
        return git_links_reply(operation, fields, expected)

    monkeypatch.setattr(git_links, "restricted_native", check)
    monkeypatch.setattr(
        workspace_sink,
        "restricted_native",
        lambda operation, fields, expected: "(version 1)" if operation == "macos_profile" else published,
    )
    monkeypatch.setattr(workspace_sink, "trusted_git_binary_for_cwd", lambda cwd: None)
    monkeypatch.setattr(workspace_sink, "_restricted_environment", lambda source, **kwargs: {})
    monkeypatch.setattr(
        workspace_sink, "_run_backend_process", lambda argv, **kwargs: launched.append(argv[-1]) or checks_exit
    )

    def authorize(request: dict[str, object]) -> dict[str, object]:
        command = request["tool_input"]["command"]  # type: ignore[index]
        asked.append(command)
        if command == PUBLISH_SUFFIX:
            return suffix_verdict or {"decision": "allow", "policy_action": "allow"}
        return first or publish_receipt()

    exit_code = workspace_sink.run_workspace_contained(
        payload(PUBLISH_COMMAND),
        workspace=tmp_path,
        cwd=tmp_path,
        authorize=authorize,
        first_receipt=first or publish_receipt(),
        timeout_seconds=30,
    )
    return exit_code, launched, asked


def test_checks_run_contained_then_the_proven_git_steps_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    published = plan(tmp_path, "npm test", native_suffix=PUBLISH_SUFFIX)
    exit_code, launched, asked = run_publish(monkeypatch, tmp_path, published)
    assert exit_code == 0
    assert launched == ["npm test"]
    # The Git steps are proven again on their own after the checks ran.
    assert asked == [PUBLISH_COMMAND, PUBLISH_SUFFIX]
    assert (tmp_path / ".git").is_dir()


LOST = "Native restricted execution preparation is unavailable (x); execution was not started."


@pytest.mark.parametrize("checks_exit", [0, 3])
def test_a_lost_check_of_git_data_keeps_the_commands_result(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], checks_exit: int
) -> None:
    only = plan(tmp_path, PUBLISH_COMMAND)
    exit_code, launched, _ = run_publish(
        monkeypatch, tmp_path, only, checks_exit=checks_exit, first=receipt(), check_after=LOST
    )
    assert (exit_code, launched) == (checks_exit, [PUBLISH_COMMAND])
    said = capsys.readouterr().err
    assert git_links.UNCHECKED in said or git_links.UNCHECKED_AND_FORGOTTEN in said
    assert "not started" not in said


@pytest.mark.parametrize("known_home", [True, False])
def test_a_lost_check_promises_another_only_when_its_note_stays(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], known_home: bool
) -> None:
    def check(operation: str, fields: dict[str, object], expected: type) -> object:
        if operation == "git_data_links_settle":
            raise RestrictedPytestError("pytest_restricted_sandbox_unavailable", LOST)
        return git_links_reply(operation, fields, expected)

    monkeypatch.setattr(git_links, "restricted_native", check)
    watch = git_links.GitDataWatch()
    guard_home = tmp_path if known_home else None
    with git_links.watched_git_data(watch, {"linked_git": None}, workspace=tmp_path, guard_home=guard_home):
        pass
    assert watch.unchecked
    assert ("next sandboxed command" in capsys.readouterr().err) is known_home


def test_a_lost_check_of_git_data_stops_the_git_steps_after_it(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    published = plan(tmp_path, "npm test", native_suffix=PUBLISH_SUFFIX)
    with pytest.raises(RestrictedPytestError, match="first part of this command ran"):
        run_publish(monkeypatch, tmp_path, published, check_after=LOST)
    assert not (tmp_path / ".git").exists()


def test_lost_verification_after_checks_reports_unrun_git_steps(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    original = workspace_sink.workspace_evidence

    def evidence(role: str, response: object, *, first: Mapping[str, object] | None = None) -> str:
        if role == "host":
            raise RestrictedPytestError("contained_run_authorization_failed", "No answer.")
        return original(role, response, first=first)

    monkeypatch.setattr(workspace_sink, "workspace_evidence", evidence)
    published = plan(tmp_path, "npm test", native_suffix=PUBLISH_SUFFIX)
    with pytest.raises(RestrictedPytestError, match="after the checks ran; they did not run"):
        run_publish(monkeypatch, tmp_path, published)
    assert not (tmp_path / ".git").exists()


def test_failed_checks_never_reach_the_git_steps(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    published = plan(tmp_path, "npm test", native_suffix=PUBLISH_SUFFIX)
    exit_code, _, asked = run_publish(monkeypatch, tmp_path, published, checks_exit=3)
    assert exit_code == 3
    assert asked == [PUBLISH_COMMAND]
    assert not (tmp_path / ".git").exists()


@pytest.mark.parametrize(
    "verdict",
    [
        {"decision": "deny", "policy_action": "review"},
        {"decision": "allow", "policy_action": "allow", "observe_mode": True},
        {"decision": "deny", "policy_action": "sandbox-required"},
    ],
)
def test_git_steps_that_no_longer_pass_do_not_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, verdict: dict[str, object]
) -> None:
    published = plan(tmp_path, "npm test", native_suffix=PUBLISH_SUFFIX)
    with pytest.raises(RestrictedPytestError):
        run_publish(monkeypatch, tmp_path, published, suffix_verdict=verdict)
    assert not (tmp_path / ".git").exists()


@pytest.mark.parametrize(
    ("published", "first"),
    [
        # A split plan needs the split receipt, and the reverse.
        ({"native_suffix": PUBLISH_SUFFIX}, receipt()),
        ({}, None),
        # The checks and the steps must rebuild the authorized command exactly.
        ({"native_suffix": "git status --short"}, None),
        ({"native_suffix": "git push origin main"}, None),
        ({"native_suffix": PUBLISH_SUFFIX, "prefix_command": "npm test"}, None),
        ({"native_suffix": PUBLISH_SUFFIX, "bootstrap_git": ["-b", "main"]}, None),
    ],
)
def test_a_split_that_differs_from_the_receipt_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    published: dict[str, object],
    first: dict[str, object] | None,
) -> None:
    with pytest.raises(RestrictedPytestError):
        run_publish(monkeypatch, tmp_path, plan(tmp_path, "npm test", **published), first=first)
    assert not (tmp_path / ".git").exists()


def test_git_steps_never_resolve_through_workspace_or_relative_path_entries(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    planted = tmp_path / "bin"
    planted.mkdir()
    marker = tmp_path / "planted-ran"
    script = planted / "git"
    script.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    script.chmod(0o755)
    host_path = workspace_sink.os.environ.get("PATH", "")
    monkeypatch.setenv("PATH", f"{planted}:bin:.:{host_path}")
    monkeypatch.chdir(tmp_path)
    published = plan(tmp_path, "npm test", native_suffix=PUBLISH_SUFFIX)
    exit_code, _, _ = run_publish(monkeypatch, tmp_path, published)
    assert exit_code == 0
    assert not marker.exists()
    assert (tmp_path / ".git").is_dir()


def test_outside_search_path_keeps_only_absolute_entries_outside_the_workspace(tmp_path: Path) -> None:
    inside = tmp_path / "node_modules" / ".bin"
    search_path = f"/usr/bin::.:bin:{tmp_path}:{inside}:{tmp_path}/../{tmp_path.name}/x:/bin"
    assert outside_search_path(search_path, tmp_path) == "/usr/bin:/bin"
