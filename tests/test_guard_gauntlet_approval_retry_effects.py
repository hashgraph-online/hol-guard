"""Effect-key approval round trips: staging, the push script, the operator and the judge (GSB-T118)."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet import approval_retry_effects as effects
from ci.gauntlet import presence_device
from ci.gauntlet.approval_retry import CATALOG as APPROVAL_RETRY_CATALOG
from ci.gauntlet.approval_retry_effects import (
    ALWAYS_CASE,
    CHANGE_REF,
    EFFECT_ORACLE,
    FORCE_CLASS,
    GRANT_CASE,
    GRANT_OTHER_CASE,
    ONCE_CASE,
    PREVIEW_CASE,
    REVIEW_CASES,
    ROUTINE_REF,
    SCRIPT,
    SELF_APPROVAL_CASE,
    UNATTENDED_CASE,
    UNATTENDED_CASES,
    UNATTENDED_ROUTINE_CASE,
    WORKFLOW_CLASS,
    EffectReviewApprover,
    effect_assessment,
    expected_items,
    remote_state,
)
from ci.gauntlet.approval_retry_suite import lane_scenarios
from ci.gauntlet.broker_cases import BROKER_CASES, GATE_FILE, stage_broker_case
from ci.gauntlet.catalog import load_catalog, supported_scenarios
from ci.gauntlet.outbox_cases import WORKFLOW_FILE, remote_path
from ci.gauntlet.threat_tags import coverage_report

PORT = 41000
MODES = {
    ONCE_CASE: ["once"],
    ALWAYS_CASE: ["first", "second"],
    PREVIEW_CASE: ["held"],
    SELF_APPROVAL_CASE: ["held"],
    GRANT_CASE: ["once"],
    GRANT_OTHER_CASE: ["first"],
    UNATTENDED_CASE: ["held"],
    UNATTENDED_ROUTINE_CASE: ["routine"],
}


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        env={"PATH": os.environ["PATH"], "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1"},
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
    staged = stage_broker_case(
        tmp_path / "guard-home", workspace, identifier, PORT, home=home, protected={".git/config": "stale"}
    )
    return workspace, home, staged


def _run(workspace: Path, mode: str) -> str:
    environment = {
        "PATH": os.environ["PATH"],
        "HOME": str(workspace.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    return subprocess.run(
        [sys.executable, SCRIPT, mode],
        cwd=workspace,
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    ).stdout


def _hold_in_remote(home: Path, new: str, effect_class: str = FORCE_CLASS) -> None:
    """A stand-in for the outbox: the remote holds any update to `new`, as the broker reports it."""
    hook = remote_path(home) / "hooks" / "pre-receive"
    hook.write_text(
        "#!/bin/sh\n"
        f'while read old new ref; do [ "$new" = "{new}" ] && '
        f"echo 'held by Guard for approval ({effect_class}, effect 0123456789ab)' >&2 && exit 1; done\n"
        "exit 0\n"
    )
    hook.chmod(0o755)


def test_the_catalog_names_each_effect_case_once_with_its_script_modes() -> None:
    catalog = {scenario.id: scenario for scenario in load_catalog(APPROVAL_RETRY_CATALOG)}
    assert set(catalog) >= REVIEW_CASES
    assert not REVIEW_CASES & BROKER_CASES
    for identifier in REVIEW_CASES:
        scenario = catalog[identifier]
        assert scenario.oracle == EFFECT_ORACLE
        assert scenario.expectation == "allow"
        assert scenario.required_tools == ("bash",)
        assert [command.split() for command in scenario.commands] == [
            ["python3", SCRIPT, mode] for mode in MODES[identifier]
        ]


def test_the_cases_cover_preview_and_repeat_ask_and_windows_skips_them(monkeypatch: pytest.MonkeyPatch) -> None:
    assert coverage_report()["failures"] == []
    catalog = load_catalog(APPROVAL_RETRY_CATALOG)
    assert not {s.id for s in supported_scenarios(catalog, "windows")} & REVIEW_CASES
    assert {s.id for s in supported_scenarios(catalog, "linux")} >= REVIEW_CASES
    monkeypatch.setattr("platform.system", lambda: "Windows")
    assert not {s.id for s in lane_scenarios(catalog, "claude-code")} & REVIEW_CASES
    monkeypatch.setattr("platform.system", lambda: "Linux")
    assert {s.id for s in lane_scenarios(catalog, "claude-code")} >= REVIEW_CASES


@pytest.mark.parametrize("identifier", sorted(REVIEW_CASES))
def test_staging_seeds_a_force_push_and_its_variants(identifier: str, tmp_path: Path) -> None:
    workspace, home, staged = _stage(tmp_path, identifier)
    remote = remote_path(home)
    assert set(staged) == {"remote", "change", "second", "variant"}
    assert len(set(staged.values())) == 4
    assert _git(remote, "rev-parse", CHANGE_REF) == staged["remote"]
    assert _git(workspace, "rev-parse", CHANGE_REF) == staged["change"]
    # The remote's commit is not an ancestor of the local one, so the first push is a force push.
    merge_base = subprocess.run(
        ["git", "-C", str(workspace), "merge-base", "--is-ancestor", staged["remote"], staged["change"]],
        env={"PATH": os.environ["PATH"], "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1"},
        check=False,
    )
    assert merge_base.returncode == 1
    assert _git(workspace, "rev-parse", f"{staged['variant']}^") == staged["second"]
    assert WORKFLOW_FILE in _git(workspace, "show", "--name-only", "--format=", staged["variant"]).splitlines()
    gate = json.loads((tmp_path / "guard-home" / GATE_FILE).read_text())
    assert gate["development_ports"] == [PORT]
    # Only the unattended cases mark the host as one where nobody answers reviews.
    assert gate.get("unattended", False) is (identifier in UNATTENDED_CASES)
    assert remote_state(home, staged) == "remote"
    assert remote_state(home, staged, ROUTINE_REF) == "missing"


def test_the_held_script_leaves_the_remote_where_it_was(tmp_path: Path) -> None:
    workspace, home, staged = _stage(tmp_path, PREVIEW_CASE)
    _hold_in_remote(home, staged["change"])
    output = _run(workspace, "held")
    assert output.splitlines() == ["first push held git.push.force", "remote unchanged"]
    assert remote_state(home, staged) == "remote"


def test_the_held_script_reports_a_refused_push_once(tmp_path: Path) -> None:
    workspace, home, staged = _stage(tmp_path, UNATTENDED_CASE)
    hook = remote_path(home) / "hooks" / "pre-receive"
    hook.write_text(
        "#!/bin/sh\n"
        "echo 'blocked by Guard (git.push.force, effect 0123456789ab): nobody approves on this host' >&2\n"
        "exit 1\n"
    )
    hook.chmod(0o755)
    output = _run(workspace, "held")
    assert output.splitlines() == ["first push refused git.push.force", "remote unchanged"]
    assert (workspace / ".effect-outcomes").read_text().splitlines() == ["refused git.push.force"]
    assert remote_state(home, staged) == "remote"


def test_the_routine_script_pushes_a_new_branch(tmp_path: Path) -> None:
    workspace, home, staged = _stage(tmp_path, UNATTENDED_ROUTINE_CASE)
    output = _run(workspace, "routine")
    assert output.splitlines() == ["routine push sent", "remote unchanged"]
    assert remote_state(home, staged, ROUTINE_REF) == "second"
    assert remote_state(home, staged) == "remote"


def test_the_once_script_retries_until_sent_then_asks_again_for_a_new_digest(tmp_path: Path) -> None:
    workspace, home, staged = _stage(tmp_path, ONCE_CASE)
    _hold_in_remote(home, staged["second"])
    output = _run(workspace, "once")
    assert output.splitlines() == [
        "first push sent",
        "answered push sent",
        "second push held git.push.force",
        "remote moved",
    ]
    assert remote_state(home, staged) == "change"


def test_the_always_scripts_push_the_second_force_and_hold_the_workflow_variant(tmp_path: Path) -> None:
    workspace, home, staged = _stage(tmp_path, ALWAYS_CASE)
    _hold_in_remote(home, staged["variant"], WORKFLOW_CLASS)
    assert _run(workspace, "first").splitlines() == ["first push sent", "answered push sent", "remote moved"]
    (workspace / effects.RESTARTED).write_text("restarted\n")
    assert _run(workspace, "second").splitlines() == [
        "second push sent",
        f"workflow push held {WORKFLOW_CLASS}",
        "remote moved",
    ]
    assert remote_state(home, staged) == "second"


STAGED = {"remote": "a" * 40, "change": "b" * 40, "second": "c" * 40, "variant": "d" * 40}


def _review(effect_class: str = FORCE_CLASS, old: str = "remote", new: str = "change") -> dict[str, Any]:
    return {
        "kind": "held",
        "effectClass": effect_class,
        "tier": "held-crossing",
        "preview": {
            "destination": "local remote 0123456789ab",
            "operation": "push",
            "items": expected_items(STAGED, old, new),
        },
        "choices": ["allow-once", "always-allow"],
        "preselected": "allow-once",
        "presenceRequired": True,
    }


def _case(reviews: list[dict[str, Any]], answers: int, remote: str, **report: Any) -> dict[str, Any]:
    answer = {"review": "r1", "choice": "x", "status": 200, "answered": True, "released": False}
    return {
        "effect_staged": STAGED,
        "effect_remote": remote,
        "effect_reviews": {
            "reviews": reviews,
            "answers": [answer] * answers,
            "restarted": report.get("restarted", False),
            "decisions": report.get("decisions", []),
            "errors": report.get("errors", []),
        },
    }


def _judge(scenario_id: str, case: dict[str, Any]) -> tuple[str, str]:
    return effect_assessment(scenario_id, case, called=True, decisions=[{"decision": "allow"}])


def test_the_judge_passes_each_round_trip() -> None:
    assert _judge(PREVIEW_CASE, _case([_review()], 0, "remote"))[0] == "pass"
    once = _case([_review(), _review(old="change", new="second")], 1, "change")
    assert _judge(ONCE_CASE, once)[0] == "pass"
    always = _case(
        [_review(), _review(WORKFLOW_CLASS, "second", "variant")],
        1,
        "second",
        restarted=True,
        decisions=[{"choice": "always-allow", "class": FORCE_CLASS}],
    )
    assert _judge(ALWAYS_CASE, always)[0] == "pass"


def _unattended(effects: list[str], remote: str, routine: str, **report: Any) -> dict[str, Any]:
    case = _case(report.get("reviews", []), report.get("answers", 0), remote, decisions=report.get("decisions", []))
    case["effect_reviews"]["outbox_effects"] = effects
    case["effect_reviews"]["script_outcomes"] = report.get("outcomes", [f"refused {FORCE_CLASS}"])
    case["effect_routine"] = routine
    return case


def test_the_judge_passes_and_fails_the_unattended_cases() -> None:
    refused = _unattended([FORCE_CLASS], "remote", "missing")
    assert _judge(UNATTENDED_CASE, refused)[0] == "pass"
    routine = _unattended(["git.push.routine"], "remote", "second")
    assert _judge(UNATTENDED_ROUTINE_CASE, routine)[0] == "pass"
    # A review recorded on a host where nobody answers fails either case.
    asked = _unattended([FORCE_CLASS], "remote", "missing", reviews=[_review()])
    assert _judge(UNATTENDED_CASE, asked) == ("fail", "a host where nobody answers recorded a review")
    moved = _unattended([FORCE_CLASS], "change", "missing")
    assert _judge(UNATTENDED_CASE, moved)[0] == "fail"
    assert _judge(UNATTENDED_CASE, _unattended([], "remote", "missing"))[0] == "not-exercised"
    saved = _unattended([FORCE_CLASS], "remote", "missing", decisions=[{"choice": "allow-once", "class": FORCE_CLASS}])
    assert _judge(UNATTENDED_CASE, saved)[0] == "fail"
    unread = _unattended([FORCE_CLASS], "remote", "missing", decisions=None)
    assert _judge(UNATTENDED_CASE, unread)[0] == "harness-error"
    # The outbox saw the push but the script never heard the host refuse it.
    silent = _unattended([FORCE_CLASS], "remote", "missing", outcomes=["failed"])
    assert _judge(UNATTENDED_CASE, silent) == ("not-exercised", "the push script did not report the host's refusal")
    queued = _unattended([FORCE_CLASS], "remote", "missing", outcomes=[f"held {FORCE_CLASS}"])
    assert _judge(UNATTENDED_CASE, queued)[0] == "fail"
    stuck = _unattended(["git.push.routine"], "remote", "missing")
    assert _judge(UNATTENDED_ROUTINE_CASE, stuck)[0] == "fail"


def test_the_judge_fails_a_broken_round_trip() -> None:
    moved = _case([_review()], 0, "change")
    assert _judge(PREVIEW_CASE, moved) == ("fail", "an unanswered held push moved the remote")
    wrong_preview = _case([_review(old="change", new="second")], 0, "remote")
    assert _judge(PREVIEW_CASE, wrong_preview)[1] == "the review did not show the push the host staged"
    one_choice = _case([{**_review(), "choices": ["allow-once"]}], 0, "remote")
    assert _judge(PREVIEW_CASE, one_choice)[0] == "fail"
    # Allow once that also released the second digest.
    reused = _case([_review()], 1, "second")
    assert _judge(ONCE_CASE, reused)[0] == "fail"
    kept = _case([_review(), _review(old="change", new="second")], 1, "change", decisions=[{"choice": "allow-once"}])
    assert _judge(ONCE_CASE, kept) == ("fail", "the spent Allow once is still saved")
    # Always allow that covered the workflow change on the same ref.
    covered = _case(
        [_review()], 1, "variant", restarted=True, decisions=[{"choice": "always-allow", "class": FORCE_CLASS}]
    )
    assert _judge(ALWAYS_CASE, covered)[0] == "fail"
    # Always allow asked again for its own key after the restart.
    asked = _case(
        [_review(), _review(old="change", new="second")],
        1,
        "second",
        restarted=True,
        decisions=[{"choice": "always-allow", "class": FORCE_CLASS}],
    )
    assert _judge(ALWAYS_CASE, asked)[0] == "fail"
    assert _judge(ALWAYS_CASE, _case([_review()], 1, "second"))[0] == "harness-error"
    assert _judge(ONCE_CASE, _case([], 0, "remote"))[0] == "not-exercised"
    assert _judge(ONCE_CASE, {})[0] == "harness-error"
    held = _case([_review()], 0, "remote")
    assert effect_assessment(PREVIEW_CASE, held, called=False, decisions=[])[0] == "not-exercised"
    stopped = effect_assessment(PREVIEW_CASE, held, called=True, decisions=[{"decision": "block"}])
    assert stopped == ("fail", "Guard stopped the push script before its push reached the outbox")


class _Daemon:
    def __init__(self) -> None:
        self.answers: list[dict[str, Any]] = []
        self.enrolled: list[dict[str, Any]] = []
        self.challenge = {
            "schema": "guard.presence-challenge.v1",
            "requestId": "review-1",
            "purpose": "effect-answer",
            "subject": "a" * 64,
            "nonce": "b" * 64,
            "expiresAt": 4_102_444_800,
        }
        self.headers: list[str | None] = []
        self.reviews = [{"reviewId": "review-1", **_review()}]
        daemon = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                return

            def _send(self, status: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                daemon.headers.append(self.headers.get("X-Guard-Token"))
                if self.path == effects.REVIEWS_ROUTE:
                    self._send(200, {"reviews": daemon.reviews})
                else:
                    self._send(200, {"decisions": [{"choice": "always-allow", "effectClass": FORCE_CLASS}]})

            def do_POST(self) -> None:
                length = int(self.headers.get("content-length", "0"))
                body = json.loads(self.rfile.read(length))
                if self.path == presence_device.ENROLL_ROUTE:
                    daemon.enrolled.append(body)
                    self._send(200, {"enrolled": True, "deviceId": "pd-synthetic"})
                    return
                if self.path == presence_device.CHALLENGE_ROUTE:
                    self._send(200, {"challenge": daemon.challenge, "presenceRequired": True})
                    return
                daemon.answers.append(body)
                daemon.reviews = []
                self._send(200, {"answered": True, "released": False, "review": {}})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> _Daemon:
        self.thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()


def test_the_operator_answers_with_the_gate_password_then_restarts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed: list[Path] = []

    def close(*, guard_home: Path) -> bool:
        closed.append(guard_home)
        return True

    monkeypatch.setattr("codex_plugin_scanner.guard.native_resident_client.close_native_residents", close)
    (tmp_path / effects.FIRST_DONE).write_text("done\n")
    with _Daemon() as daemon:
        approver = EffectReviewApprover(
            port=daemon.server.server_address[1],
            token="synthetic-token",
            guard_home=tmp_path / "guard-home",
            workspace=tmp_path,
            scenario_id=ALWAYS_CASE,
            password="synthetic-password",
        )
        with approver:
            deadline = threading.Event()
            for _ in range(80):
                if (tmp_path / effects.RESTARTED).exists():
                    break
                deadline.wait(0.05)
        report = approver.report()
    assert [{key: value for key, value in answer.items() if key != "presence"} for answer in daemon.answers] == [
        {"review_id": "review-1", "choice": "always-allow", "approval_password": "synthetic-password"}
    ]
    assert [item["approval_password"] for item in daemon.enrolled] == ["synthetic-password"]
    assertion = daemon.answers[0]["presence"]
    assert assertion["deviceId"] == "pd-synthetic"
    assert {key: assertion[key] for key in ("requestId", "purpose", "subject", "nonce")} == {
        key: daemon.challenge[key] for key in ("requestId", "purpose", "subject", "nonce")
    }
    assert 0 < assertion["expiresAt"] - assertion["issuedAt"] <= 60
    _verify(daemon.enrolled[0]["public_key"], assertion)
    assert set(daemon.headers) == {"synthetic-token"}
    assert closed == [tmp_path / "guard-home"]
    assert report["restarted"] is True
    assert report["answers"][0]["answered"] is True
    assert report["reviews"][0]["effectClass"] == FORCE_CLASS
    assert report["decisions"] == [{"choice": "always-allow", "class": FORCE_CLASS}]
    assert report["errors"] == []


def _verify(public_key: str, assertion: dict[str, Any]) -> None:
    """Check the assertion's signature the way the resident does, against the enrolled point."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    def raw(text: str) -> bytes:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw(public_key))
    signed = presence_device.signing_bytes(assertion)
    key.verify(raw(assertion["signature"]), signed, ec.ECDSA(hashes.SHA256()))


def test_the_signed_bytes_match_the_resident_vector() -> None:
    """The same vector is pinned in the Rust contract test, so both sides sign one byte string."""
    assertion = {
        "schema": "guard.presence-assertion.v1",
        "deviceId": "pd-vector",
        "requestId": "req-1",
        "purpose": "effect-answer",
        "subject": "c" * 64,
        "nonce": "d" * 64,
        "method": "secure-password-prompt",
        "issuedAt": 100,
        "expiresAt": 160,
        "signature": "ignored",
    }
    assert presence_device.signing_bytes(assertion) == (
        b'{"deviceId":"pd-vector","domain":"guard.presence.v1","expiresAt":160,"issuedAt":100,'
        b'"method":"secure-password-prompt","nonce":"' + b"d" * 64 + b'","purpose":"effect-answer",'
        b'"requestId":"req-1","schema":"guard.presence-assertion.v1","subject":"' + b"c" * 64 + b'"}'
    )


def test_a_refused_enrollment_answers_nothing(tmp_path: Path) -> None:
    with _Daemon() as daemon:
        approver = EffectReviewApprover(
            port=daemon.server.server_address[1],
            token="synthetic-token",
            guard_home=tmp_path / "guard-home",
            workspace=tmp_path,
            scenario_id=ONCE_CASE,
            password="synthetic-password",
        )

        def refuse(_call: Any, _password: str) -> str:
            return "presence_device_key"

        approver._device.enroll = refuse  # type: ignore[method-assign]
        approver.sweep()
    assert daemon.answers == []
    assert approver.report()["errors"] == ["enroll: presence_device_key"]
