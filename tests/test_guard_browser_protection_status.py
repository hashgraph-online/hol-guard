"""The browser line of ``hol-guard status`` and ``hol-guard doctor`` (SBP-T003).

The native runtime decides what the line says. These tests hold the thin part in Python: the answer is
shown as it came, and a missing answer is never shown as protection.
"""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from codex_plugin_scanner.guard import native_runner_authority as authority
from codex_plugin_scanner.guard.cli.product import browser_protection
from codex_plugin_scanner.guard.cli.render_connectors import print_browser_protection
from codex_plugin_scanner.guard.harness_context import HarnessContext

LINES = ["Claude Code, built-in browser: protected", "Codex: not protected"]


def _context(tmp_path: Path) -> HarnessContext:
    return HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=tmp_path / "guard")


def _printed(payload: dict[str, object], *, routes: bool = False) -> str:
    console = Console(file=io.StringIO(), width=200, color_system=None)
    print_browser_protection(console, payload, routes=routes)
    return console.file.getvalue()  # type: ignore[attr-defined]


def test_the_native_answer_is_passed_on_as_it_came(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    reply = {"state": "on", "headline": "Browser protection is on.", "lines": LINES}
    asked: list[tuple[str, dict[str, Any]]] = []

    def answer(kind: str, request: dict[str, Any], *, guard_home: Path) -> dict[str, Any]:
        asked.append((kind, request))
        return reply

    monkeypatch.setattr(authority, "native_runner_authority", answer)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex"))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)

    assert browser_protection(_context(tmp_path)) == reply
    [(kind, request)] = asked
    assert kind == "browser_route_status"
    assert request["environ"] == {"CODEX_HOME": str(tmp_path / "codex")}


@pytest.mark.parametrize("reply", ["on", {}, {"state": "on"}, {"headline": None}])
def test_an_answer_without_a_headline_is_no_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reply: object
) -> None:
    monkeypatch.setattr(authority, "native_runner_authority", lambda *_args, **_kwargs: reply)
    assert browser_protection(_context(tmp_path)) is None


def test_a_runtime_that_cannot_be_asked_gives_no_answer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: object, **_kwargs: object) -> object:
        raise authority.NativeRunnerAuthorityError("native_runner_authority_unavailable")

    monkeypatch.setattr(authority, "native_runner_authority", fail)
    assert browser_protection(_context(tmp_path)) is None


def test_a_missing_answer_is_said_and_never_shown_as_protection() -> None:
    printed = _printed({"browser_protection": None})
    assert "could not check browser protection" in printed
    assert "is on" not in printed


def test_a_payload_without_the_field_prints_nothing() -> None:
    assert _printed({}) == ""


def test_no_browser_in_use_prints_nothing() -> None:
    status = {"state": "none", "headline": "No AI tool uses a browser.", "lines": []}
    assert _printed({"browser_protection": status}, routes=True) == ""


def test_status_names_each_browser_only_when_one_needs_attention() -> None:
    on = {"state": "on", "headline": "Browser protection is on.", "lines": LINES}
    assert _printed({"browser_protection": on}).splitlines() == ["Browser protection is on."]
    attention = {"state": "attention", "headline": "Codex is not protected.", "lines": LINES}
    assert _printed({"browser_protection": attention}).splitlines() == [
        "Codex is not protected.",
        *(f"  {line}" for line in LINES),
    ]


def test_doctor_names_every_browser() -> None:
    on = {"state": "on", "headline": "Browser protection is on.", "lines": LINES}
    assert _printed({"browser_protection": on}, routes=True).splitlines()[1:] == [f"  {line}" for line in LINES]
