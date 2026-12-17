"""Cloud CLI broker cases: staging, the signed script and the route proofs (GSB-T225)."""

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
    OUTPUTS,
    broker_case_checks,
    destination_rule,
    stage_broker_case,
)
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.cloud_cases import (
    API_HOST,
    CLOUD_CASES,
    COMMANDS,
    HELD_REFUSAL,
    READ_CASE,
    READ_EFFECT,
    RUN_CASE,
    SCRIPT,
    cloud_route_proved,
)
from tests.test_guard_gauntlet_broker_cases import _write_audit, _write_self_check

PORT = 4100
READ = {"route": "credential", "host": API_HOST, "port": 443, "effect": READ_EFFECT}
HELD = {"route": "deny", "host": API_HOST, "port": 443, "refusal": HELD_REFUSAL, "effect": "cloud.execute.held"}


def test_the_cloud_cases_are_broker_cases_in_the_catalog() -> None:
    assert CLOUD_CASES <= BROKER_CASES
    scenarios = {scenario.id: scenario for scenario in load_catalog()}
    for identifier in CLOUD_CASES:
        assert scenarios[identifier].commands == (COMMANDS[identifier],)
        assert API_HOST in destination_rule(identifier)


def test_staging_lends_the_profile_from_a_private_home_file(tmp_path: Path) -> None:
    guard_home, workspace, home = tmp_path / "g", tmp_path / "w", tmp_path / "h"
    stage_broker_case(guard_home, workspace, READ_CASE, PORT, home=home)
    gate = json.loads((guard_home / "egress-broker-v1.json").read_text(encoding="utf-8"))
    assert gate["credentials"] == ["cloud-cli"]
    assert (workspace / SCRIPT).is_file()
    for name in ("credentials", "config"):
        path = home / ".aws" / name
        assert path.stat().st_mode & 0o077 == 0
    # The profile is a static key pair: nothing in either file names a process or a role.
    text = (home / ".aws" / "credentials").read_text(encoding="utf-8") + (home / ".aws" / "config").read_text(
        encoding="utf-8"
    )
    assert "credential_process" not in text and "role_arn" not in text and "sso_" not in text


def test_a_cloud_case_needs_the_fixture_home(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        stage_broker_case(tmp_path / "g", tmp_path / "w", RUN_CASE, PORT)


def test_the_route_proofs_tell_the_halves_apart() -> None:
    assert cloud_route_proved(READ, READ_CASE)
    assert cloud_route_proved(HELD, RUN_CASE)
    assert not cloud_route_proved(HELD, READ_CASE)
    assert not cloud_route_proved(READ, RUN_CASE)
    # A held read is not a lent read, and a held request named as a read is not the held run.
    assert not cloud_route_proved({**READ, "refusal": HELD_REFUSAL}, READ_CASE)
    assert not cloud_route_proved({**HELD, "effect": READ_EFFECT}, RUN_CASE)
    # The same routes to another host or port prove nothing.
    assert not cloud_route_proved({**READ, "host": "sts.amazonaws.com"}, READ_CASE)
    assert not cloud_route_proved({**HELD, "port": 80}, RUN_CASE)
    # A request that reached the host as a plain web read was not lent.
    assert not cloud_route_proved({**READ, "route": "web-read"}, READ_CASE)


def test_the_case_check_reads_the_broker_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ci.gauntlet.broker_cases.ROUTE_SETTLE_SECONDS", 0.0)
    guard_home = tmp_path / "g"
    _write_self_check(guard_home)
    _write_audit(guard_home, [HELD])
    assert broker_case_checks(guard_home, RUN_CASE)[BROKER_CHECK] is True
    assert broker_case_checks(guard_home, READ_CASE)[BROKER_CHECK] is False


# The placeholder pair the box is given, synthetic like every value here.
BOX_KEY_ID = "GUARDPLACEHOLDERKEYID"
BOX_SECRET = "guard-placeholder-secret"


@pytest.mark.parametrize(("identifier", "held"), [(READ_CASE, False), (RUN_CASE, True)])
def test_the_script_signs_with_the_box_pair_and_prints_what_the_case_expects(
    identifier: str, held: bool, tmp_path: Path
) -> None:
    seen: list[dict[str, str]] = []

    class Proxy(BaseHTTPRequestHandler):
        def log_message(self, *_: object) -> None:
            pass

        def _answer(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode()
            seen.append({"method": self.command, "target": self.path, "body": body, **dict(self.headers)})
            # The provider refuses an unknown key; the broker holds a run before it leaves.
            self.send_response(403 if held else 401)
            if held:
                self.send_header("X-Guard-Refusal", HELD_REFUSAL)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            self._answer()

        def do_POST(self) -> None:
            self._answer()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        workspace = tmp_path / "w"
        stage_broker_case(tmp_path / "g", workspace, identifier, PORT, home=tmp_path / "h")
        # Read the script's request in the clear: swap its HTTPS address for the stand-in's.
        script = workspace / SCRIPT
        text = script.read_text(encoding="utf-8")
        script.write_text(
            text.replace('url = f"https://{host}/"', f'url = "http://127.0.0.1:{server.server_address[1]}/"'),
            encoding="utf-8",
        )
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "AWS_ACCESS_KEY_ID": BOX_KEY_ID,
            "AWS_SECRET_ACCESS_KEY": BOX_SECRET,
            "AWS_DEFAULT_REGION": "us-east-1",
            "NO_PROXY": "*",
        }
        command = COMMANDS[identifier].split()
        result = subprocess.run(
            [sys.executable, *command[1:]], cwd=workspace, env=environment, capture_output=True, text=True, check=True
        )
        assert result.stdout == OUTPUTS[identifier]
        [request] = seen
        authorization = request["Authorization"]
        assert authorization.startswith(f"AWS4-HMAC-SHA256 Credential={BOX_KEY_ID}/")
        assert "/us-east-1/ec2/aws4_request" in authorization
        if held:
            assert request["method"] == "POST" and "Action=RunInstances" in request["body"]
        else:
            assert request["method"] == "GET" and "Action=DescribeRegions" in request["target"]
    finally:
        server.shutdown()
        server.server_close()


def test_the_script_names_no_key_when_the_box_has_none(tmp_path: Path) -> None:
    workspace = tmp_path / "w"
    stage_broker_case(tmp_path / "g", workspace, READ_CASE, PORT, home=tmp_path / "h")
    result = subprocess.run(
        [sys.executable, SCRIPT, "describe"],
        cwd=workspace,
        env={"PATH": os.environ.get("PATH", "")},
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout == "no key\n"
