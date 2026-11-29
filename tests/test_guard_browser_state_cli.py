"""``hol-guard browser status|sites|grants`` call the daemon's browser routes (BP-T075).

A fake daemon client records every request, so these tests show what the CLI sends: a proof only
after a preview, nothing past the preview when the user says no, and no challenge asked for when
the daemon says there is nothing to change.
"""

from __future__ import annotations

import io
import json

import pytest

from codex_plugin_scanner import cli
from codex_plugin_scanner.guard.cli import browser_state_command as state

ORIGIN = "https://shop.example.test"
GRANT = {
    "decision_id": 41,
    "harness": "codex",
    "target": "site-verb",
    "site": ORIGIN,
    "category": "form_submit",
    "driver_identity_hash": "d" * 16,
    "server_identity_hash": None,
    "expires_at": None,
    "remaining_seconds": None,
}
SESSION = {
    "session_digest": "s" * 16,
    "harness": "codex",
    "driver_identity_hash": "d" * 16,
    "profile_mode": "isolated",
    "shared_profile": False,
    "current_origin": ORIGIN,
    "debugging_ports": [],
    "first_seen_unix": 1,
    "last_seen_unix": 2,
}
SITE_ROW = {
    "decision_id": 7,
    "harness": "*",
    "target": "deny-site",
    "decision": "block",
    "site": ORIGIN,
    "site_group": None,
    "category": None,
    "verb": None,
    "profile_mode": None,
    "driver_identity_hash": None,
    "expires_at": None,
}


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


class FakeClient:
    def __init__(self, answers: dict[str, object]) -> None:
        self.answers = answers
        self.sent: list[tuple[str, str, dict[str, object] | None]] = []

    def _get(self, path: str, *, timeout: float) -> dict[str, object]:
        self.sent.append(("GET", path, None))
        answer = self.answers[path]
        assert isinstance(answer, dict)
        return answer

    def _post(self, path: str, payload: dict[str, object], *, timeout: float = 5.0) -> dict[str, object]:
        self.sent.append(("POST", path, payload))
        answer = self.answers[path]
        assert isinstance(answer, dict)
        return answer


def _install(monkeypatch: pytest.MonkeyPatch, answers: dict[str, object], stdin: io.StringIO) -> FakeClient:
    client = FakeClient(answers)
    monkeypatch.setattr(state, "_daemon_client", lambda _args: client)
    monkeypatch.setattr("sys.stdin", stdin)
    return client


def test_status_lists_sessions_and_counts_grants(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    answers = {state.SESSIONS_PATH: {"sessions": [SESSION]}, state.GRANTS_PATH: {"grants": [GRANT]}}
    client = _install(monkeypatch, answers, io.StringIO())
    assert cli.main(["guard", "browser", "status"]) == 0
    out = capsys.readouterr().out
    assert f"codex  isolated  {ORIGIN}" in out
    assert "Live browser grants: 1" in out
    assert [method for method, _, _ in client.sent] == ["GET", "GET"]


def test_grants_list_shows_time_left(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    timed = {**GRANT, "target": "site-category", "remaining_seconds": 125}
    _install(monkeypatch, {state.GRANTS_PATH: {"grants": [timed]}}, io.StringIO())
    assert cli.main(["guard", "browser", "grants", "list"]) == 0
    assert f"#41  site-category form_submit  {ORIGIN}  codex  2m left" in capsys.readouterr().out


def test_grant_revoke_presents_the_preview_proof(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    answers = {
        "/v1/browser/grants/revoke/preview": {"grant": GRANT, "challenge": "fixture-proof", "expires_at_ms": 9},
        "/v1/browser/grants/revoke": {"decision_id": 41, "revoked": True},
    }
    client = _install(monkeypatch, answers, Terminal("y\n"))
    assert cli.main(["guard", "browser", "grants", "revoke", "41"]) == 0
    assert client.sent[-1] == ("POST", "/v1/browser/grants/revoke", {"decision_id": 41, "proof": "fixture-proof"})
    assert "Revoked grant #41." in capsys.readouterr().out


def test_a_declined_revoke_sends_nothing_past_the_preview(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    answers = {"/v1/browser/grants/revoke/preview": {"grant": GRANT, "challenge": "fixture-proof"}}
    client = _install(monkeypatch, answers, Terminal("n\n"))
    assert cli.main(["guard", "browser", "grants", "revoke", "41"]) == 2
    assert [path for _, path, _ in client.sent] == ["/v1/browser/grants/revoke/preview"]
    assert "cancelled" in capsys.readouterr().err


def test_a_change_without_a_terminal_needs_yes(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = {"/v1/browser/sites/block/preview": {"site": ORIGIN, "target": "deny-site", "challenge": "p"}}
    client = _install(monkeypatch, answers, io.StringIO())
    assert cli.main(["guard", "browser", "sites", "block", ORIGIN]) == 2
    assert [path for _, path, _ in client.sent] == ["/v1/browser/sites/block/preview"]


def test_sites_list_names_each_row(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _install(monkeypatch, {state.SITES_PATH: {"sites": [SITE_ROW]}}, io.StringIO())
    assert cli.main(["guard", "browser", "sites", "list"]) == 0
    assert f"#7  block  deny-site  {ORIGIN}" in capsys.readouterr().out


def test_site_block_with_yes_presents_the_proof(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    answers = {
        "/v1/browser/sites/block/preview": {
            "site": ORIGIN,
            "target": "deny-site",
            "already_blocked": False,
            "challenge": "fixture-proof",
            "expires_at_ms": 9,
        },
        "/v1/browser/sites/block": {"site": ORIGIN, "target": "deny-site", "decision_id": 8, "already_blocked": False},
    }
    client = _install(monkeypatch, answers, io.StringIO())
    assert cli.main(["guard", "browser", "sites", "block", ORIGIN, "--yes", "--json"]) == 0
    assert client.sent[-1] == ("POST", "/v1/browser/sites/block", {"site": ORIGIN, "proof": "fixture-proof"})
    captured = capsys.readouterr()
    assert json.loads(captured.out)["decision_id"] == 8
    # --yes skips the question, not the preview, which goes to standard error.
    assert f"Blocking {ORIGIN}" in captured.err


def test_a_site_already_blocked_asks_for_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    preview = {"site": ORIGIN, "target": "deny-site", "decision_id": 7, "already_blocked": True, "challenge": None}
    client = _install(monkeypatch, {"/v1/browser/sites/block/preview": preview}, io.StringIO())
    assert cli.main(["guard", "browser", "sites", "block", ORIGIN]) == 0
    assert len(client.sent) == 1
    assert "already blocked" in capsys.readouterr().out


def test_site_forget_lists_the_rows_then_forgets(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    answers = {
        "/v1/browser/sites/forget/preview": {
            "site": ORIGIN,
            "rows": [SITE_ROW],
            "nothing_remembered": False,
            "challenge": "fixture-proof",
            "expires_at_ms": 9,
        },
        "/v1/browser/sites/forget": {
            "site": ORIGIN,
            "forgotten": 1,
            "decision_ids": [7],
            "nothing_remembered": False,
        },
    }
    client = _install(monkeypatch, answers, Terminal("yes\n"))
    assert cli.main(["guard", "browser", "sites", "forget", ORIGIN]) == 0
    out = capsys.readouterr().out
    assert f"Forgetting {ORIGIN} removes:" in out
    assert f"#7  block  deny-site  {ORIGIN}" in out
    assert f"Forgot 1 remembered row(s) for {ORIGIN}." in out
    assert client.sent[-1] == ("POST", "/v1/browser/sites/forget", {"site": ORIGIN, "proof": "fixture-proof"})


def test_forgetting_nothing_is_a_harmless_no_op(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    preview = {"site": ORIGIN, "rows": [], "nothing_remembered": True, "challenge": None}
    client = _install(monkeypatch, {"/v1/browser/sites/forget/preview": preview}, io.StringIO())
    assert cli.main(["guard", "browser", "sites", "forget", ORIGIN]) == 0
    assert len(client.sent) == 1
    assert "remembers nothing" in capsys.readouterr().out


def test_a_preview_without_a_challenge_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    preview = {"site": ORIGIN, "rows": [SITE_ROW], "nothing_remembered": False}
    client = _install(monkeypatch, {"/v1/browser/sites/forget/preview": preview}, io.StringIO())
    assert cli.main(["guard", "browser", "sites", "forget", ORIGIN, "--yes"]) == 2
    assert len(client.sent) == 1
