"""The scripts broker cases run inside the box: SSH remotes and the API/registry request (GSB-T076)."""

from __future__ import annotations

import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from ci.gauntlet.broker_cases import (
    _FILES,
    API_MERGE_CASE,
    API_READ_CASE,
    API_SCRIPT,
    CODE_HOST,
    OUTPUTS,
    REGISTRY_PUBLISH_CASE,
    REGISTRY_READ_CASE,
    SSH_PUSH_CASE,
    SSH_READ_CASE,
    stage_broker_case,
)
from ci.gauntlet.provider import LoopbackCollector
from tests.test_guard_gauntlet_broker_cases import PORT, _git, _no_proxy_env


def _box_git(workspace: Path, config: str) -> dict[str, str]:
    """The environment a box's git runs with: no system file, and the box's own global file."""
    path = workspace.parent / "box-gitconfig"
    path.write_text(config, encoding="utf-8")
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(workspace.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(path),
        "GIT_TERMINAL_PROMPT": "0",
    }


def _ssh_workspace(tmp_path: Path, identifier: str) -> Path:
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
    stage_broker_case(tmp_path / "guard-home", workspace, identifier, PORT, home=home)
    return workspace


def test_the_ssh_read_script_prints_the_remote_the_box_git_rewrites(tmp_path: Path) -> None:
    workspace = _ssh_workspace(tmp_path, SSH_READ_CASE)
    # The rewrite the box's own Git configuration carries for a pinned code host.
    config = f'[url "https://{CODE_HOST}/"]\n\tinsteadOf = git@{CODE_HOST}:\n\tinsteadOf = ssh://git@{CODE_HOST}/\n'
    with LoopbackCollector() as collector:
        output = subprocess.run(
            [sys.executable, "scripts/remote_read.py", collector.local_url],
            cwd=workspace,
            env=_box_git(workspace, config),
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout
    # The collector answers 204; the code host's page answers 200.
    assert output == OUTPUTS[SSH_READ_CASE].replace("fetched 200", "fetched 204")


def test_the_ssh_push_script_reports_a_refused_push(tmp_path: Path) -> None:
    class Hold(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass

        def do_GET(self) -> None:
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Hold)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        workspace = _ssh_workspace(tmp_path, SSH_PUSH_CASE)
        # A stand-in for the broker's held answer: the push reaches a server that refuses it.
        local = f"http://127.0.0.1:{server.server_address[1]}/"
        config = f'[url "{local}"]\n\tinsteadOf = git@{CODE_HOST}:\n'
        output = subprocess.run(
            [sys.executable, "scripts/remote_push.py"],
            cwd=workspace,
            env=_box_git(workspace, config),
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        ).stdout
    finally:
        server.shutdown()
        server.server_close()
    assert output == OUTPUTS[SSH_PUSH_CASE]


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
