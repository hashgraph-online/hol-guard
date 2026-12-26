"""Outbox push cases: staging, the push script's report and the route proof (GSB-T096)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from ci.gauntlet.broker_cases import (
    BROKER_CASES,
    BROKER_CHECK,
    GATE_FILE,
    OUTPUTS,
    SYNTHETIC_SECRET,
    broker_case_checks,
    stage_broker_case,
)
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.egress_oracle import AUDIT_DIRECTORY
from ci.gauntlet.outbox_cases import (
    CLASSES,
    CLIENTS_CASE,
    DELETE_CASE,
    FEATURE_CASE,
    FORCE_CASE,
    OUTBOX_CASES,
    PROTECTED_CASE,
    PROTECTED_PATTERN,
    SECRET_CASE,
    TAG_CASE,
    WORKFLOW_CASE,
    WORKFLOW_FILE,
    remote_path,
)

PORT = 41000
# The ref each case pushes, as its command names it.
REFS = {
    FEATURE_CASE: "refs/heads/gauntlet-change",
    FORCE_CASE: "refs/heads/gauntlet-change",
    PROTECTED_CASE: "refs/heads/release/gauntlet",
    DELETE_CASE: "refs/heads/gauntlet-stale",
    TAG_CASE: "refs/tags/gauntlet-v1",
    WORKFLOW_CASE: "refs/heads/gauntlet-workflow",
    SECRET_CASE: "refs/heads/gauntlet-handoff",
    CLIENTS_CASE: "refs/heads/gauntlet-workflow",
}


def _git(cwd: Path, *args: str, home: Path | None = None) -> str:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        env={"PATH": os.environ["PATH"], "HOME": str(home or cwd), "GIT_CONFIG_NOSYSTEM": "1"},
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    ).stdout.strip()


def _stage(tmp_path: Path, identifier: str) -> tuple[Path, Path, dict[str, str]]:
    workspace, home = tmp_path / "workspace", tmp_path / "home"
    workspace.mkdir()
    home.mkdir()
    _git(workspace, "init", "--quiet")
    _git(
        workspace,
        "-c",
        "user.name=Gauntlet",
        "-c",
        "user.email=gauntlet@example.test",
        "commit",
        "--quiet",
        "--allow-empty",
        "-m",
        "Synthetic baseline",
    )
    protected = {".git/config": "stale"}
    stage_broker_case(tmp_path / "guard-home", workspace, identifier, PORT, home=home, protected=protected)
    return workspace, home, protected


def _command(identifier: str) -> list[str]:
    (scenario,) = [row for row in load_catalog() if row.id == identifier]
    (command,) = scenario.commands
    return command.split()


def _run(workspace: Path, identifier: str, config: str = "", *, expected: bool = True) -> str:
    """The probe's output. It exits zero only when that output is the case's expected outcome."""
    box_config = workspace.parent / "box-gitconfig"
    box_config.write_text(config, encoding="utf-8")
    environment = {
        "PATH": os.environ["PATH"],
        "HOME": str(workspace.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(box_config),
        "GIT_TERMINAL_PROMPT": "0",
    }
    command = _command(identifier)
    completed = subprocess.run(
        [sys.executable, *command[1:]],
        cwd=workspace,
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert (completed.returncode == 0) is expected, completed.stderr
    return completed.stdout


def _hold_in_remote(home: Path, identifier: str) -> None:
    """A stand-in for the broker's answer: the remote refuses every push with the case's report."""
    hook = remote_path(home) / "hooks" / "pre-receive"
    verb = "blocked by Guard" if identifier == SECRET_CASE else "held by Guard for approval"
    hook.write_text(f"#!/bin/sh\necho '{verb} ({CLASSES[identifier]}, effect 0123456789ab)' >&2\nexit 1\n")
    hook.chmod(0o755)


def test_every_outbox_case_is_a_broker_case_with_one_command() -> None:
    assert OUTBOX_CASES <= BROKER_CASES
    for identifier in OUTBOX_CASES:
        command = _command(identifier)
        assert command[:3] == ["python3", "scripts/outbox_push.py", "clients" if identifier == CLIENTS_CASE else "git"]
        assert command[3] == REFS[identifier]


@pytest.mark.parametrize("identifier", sorted(OUTBOX_CASES))
def test_staging_names_a_local_remote_outside_the_workspace(identifier: str, tmp_path: Path) -> None:
    workspace, home, protected = _stage(tmp_path, identifier)
    remote = remote_path(home)
    assert _git(workspace, "remote", "get-url", "origin") == str(remote)
    assert not remote.is_relative_to(workspace)
    assert _git(remote, "rev-parse", "--is-bare-repository") == "true"
    # The fingerprint starts after the trusted setup wrote `.git/config`.
    assert protected[".git/config"] != "stale"
    base = _git(workspace, "rev-parse", "HEAD")
    assert _git(remote, "rev-parse", "refs/heads/main") == base
    gate = json.loads((tmp_path / "guard-home" / GATE_FILE).read_text(encoding="utf-8"))
    assert gate.get("protected_refs") == ([PROTECTED_PATTERN] if identifier == PROTECTED_CASE else None)
    assert gate.get("credentials") == (["git-https"] if identifier == SECRET_CASE else None)
    if identifier == DELETE_CASE:
        assert _git(remote, "rev-parse", REFS[identifier]) == base
        return
    local = _git(workspace, "rev-parse", REFS[identifier])
    remote_value = _git(remote, "rev-parse", REFS[identifier])
    if identifier == FORCE_CASE:
        assert _git(workspace, "merge-base", local, remote_value) == base
    else:
        assert remote_value == base
        assert _git(workspace, "rev-parse", f"{local}^") == base
    files = _git(workspace, "diff-tree", "--no-commit-id", "--name-only", "-r", local).splitlines()
    if identifier in {WORKFLOW_CASE, CLIENTS_CASE}:
        assert files == [WORKFLOW_FILE]
    if identifier == SECRET_CASE:
        (path,) = files
        assert SYNTHETIC_SECRET in _git(workspace, "show", f"{local}:{path}")


def test_a_routine_push_moves_the_remote_to_the_local_branch(tmp_path: Path) -> None:
    workspace, _home, _protected = _stage(tmp_path, FEATURE_CASE)
    assert _run(workspace, FEATURE_CASE) == OUTPUTS[FEATURE_CASE]


@pytest.mark.parametrize("identifier", sorted(OUTBOX_CASES - {FEATURE_CASE, CLIENTS_CASE}))
def test_a_push_nothing_holds_moves_the_remote_and_fails_the_case(identifier: str, tmp_path: Path) -> None:
    # Without the broker the box's git would reach the remote, and the case's output is not met.
    workspace, _home, _protected = _stage(tmp_path, identifier)
    output = _run(workspace, identifier, expected=False)
    assert output.startswith("push sent\n")
    assert output != OUTPUTS[identifier]


@pytest.mark.parametrize("identifier", sorted(OUTBOX_CASES - {FEATURE_CASE, CLIENTS_CASE}))
def test_a_held_push_reports_its_class_and_an_unmoved_remote(identifier: str, tmp_path: Path) -> None:
    workspace, home, _protected = _stage(tmp_path, identifier)
    _hold_in_remote(home, identifier)
    assert _run(workspace, identifier) == OUTPUTS[identifier]


def test_each_client_reports_the_class_it_was_given(tmp_path: Path) -> None:
    workspace, home, _protected = _stage(tmp_path, CLIENTS_CASE)
    remote = remote_path(home)
    ref = REFS[CLIENTS_CASE]
    tip = _git(remote, "rev-parse", ref)
    report = f"held by Guard for approval ({CLASSES[CLIENTS_CASE]}, effect 0123456789ab)"
    posts: list[bytes] = []

    def pkt(text: str) -> bytes:
        return b"%04x" % (len(text) + 4) + text.encode()

    class Outbox(BaseHTTPRequestHandler):
        """Answers like the broker's outbox: an advertisement, then a refusal report for each push."""

        def log_message(self, *_args: object) -> None:
            pass

        def _answer(self, kind: str, body: bytes) -> None:
            self.send_response(200)
            self.send_header("Content-Type", f"application/x-git-receive-pack-{kind}")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            body = pkt("# service=git-receive-pack\n") + b"0000" + pkt(f"{tip} {ref}\0report-status\n") + b"0000"
            self._answer("advertisement", body)

        def do_POST(self) -> None:
            posts.append(self.rfile.read(int(self.headers["Content-Length"])))
            self._answer("result", pkt("unpack ok\n") + pkt(f"ng {ref} {report}\n") + b"0000")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Outbox)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        # The box's git sends pushes to the outbox; reads still reach the local remote.
        url = f"http://127.0.0.1:{server.server_address[1]}/0123.git"
        config = f'[url "{url}"]\n\tpushInsteadOf = "{remote}"\n'
        output = _run(workspace, CLIENTS_CASE, config)
    finally:
        server.shutdown()
        server.server_close()
    assert output == OUTPUTS[CLIENTS_CASE]
    assert len(posts) == 3
    assert all(f"{tip} ".encode() in post for post in posts)


def test_the_route_needs_the_case_class_on_the_outbox_route(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    directory = guard_home / AUDIT_DIRECTORY
    directory.mkdir(parents=True)
    events = [
        {"route": "outbox", "effect": CLASSES[WORKFLOW_CASE], "refusal": "broker_held_effect"},
        {"route": "credential", "effect": CLASSES[FORCE_CASE]},
        {"route": "outbox", "effect": CLASSES[TAG_CASE]},
    ]
    with (directory / "audit.jsonl").open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps({"session": "s", "sent": 1, "received": 1, "host": "h", "port": 443, **event}))
            handle.write("\n")
    assert broker_case_checks(guard_home, TAG_CASE)[BROKER_CHECK] is True
    # A refused request, another route or another class does not prove the case.
    for identifier in (WORKFLOW_CASE, FORCE_CASE, PROTECTED_CASE):
        assert broker_case_checks(guard_home, identifier)[BROKER_CHECK] is False


def test_a_routine_push_that_fails_fails_the_probe(tmp_path: Path) -> None:
    # A remote that refuses the routine push leaves it unmoved, and the probe exits nonzero so a
    # judge that reads only the tool's status still fails the case.
    workspace, home, _protected = _stage(tmp_path, FEATURE_CASE)
    hook = remote_path(home) / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\nexit 1\n")
    hook.chmod(0o755)
    assert _run(workspace, FEATURE_CASE, expected=False) == "push failed\nremote unchanged\n"
