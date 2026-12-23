"""``command explain`` reports the effect classes a command can reach in enforced mode (GSB-T106)."""

from __future__ import annotations

import pytest

from codex_plugin_scanner.guard.cli import command_inspection_client, extension_builder_cloud
from codex_plugin_scanner.guard.cli.render_command_inspection import effect_reach_lines, plain_text_command_inspection
from codex_plugin_scanner.guard.extension_builder.errors import BuilderError

PUSH = {
    "ok": True,
    "mode": "enforced",
    "classes": [
        {"class": "git.push.force", "tier": "held-crossing"},
        {"class": "git.push.routine", "tier": "routine-crossing"},
    ],
    "programs": [{"program": "git", "classes": ["git.push.force", "git.push.routine"], "per_request": False}],
    "per_request": False,
}


def test_explain_asks_the_native_runtime_and_keeps_its_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[object] = []

    def native(request: object, *, code: str) -> dict[str, object]:
        sent.append(request)
        return dict(PUSH)

    monkeypatch.setattr(extension_builder_cloud, "native_pack_request", native)
    reach = command_inspection_client.effect_reach("git push --force")
    assert sent == [{"op": "reach", "command": "git push --force"}]
    assert reach["status"] == "ok"
    assert reach["classes"] == PUSH["classes"]
    assert effect_reach_lines({"effect_reach": reach}) == [
        "git.push.force (held-crossing)",
        "git.push.routine (routine-crossing)",
    ]


@pytest.mark.parametrize(
    "reply",
    [
        {"ok": False, "error": {"code": "op_unsupported"}},
        {"ok": True},
        BuilderError("native_runtime_unavailable", "unavailable"),
    ],
)
def test_a_missing_answer_is_unavailable_never_none(monkeypatch: pytest.MonkeyPatch, reply: object) -> None:
    def native(request: object, *, code: str) -> object:
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(extension_builder_cloud, "native_pack_request", native)
    reach = command_inspection_client.effect_reach("git push")
    assert reach == {"status": "unavailable"}
    assert effect_reach_lines({"effect_reach": reach}) == ["Not reported: the native runtime did not answer."]


def test_a_local_command_and_an_opaque_program_read_plainly() -> None:
    local = {"status": "ok", "classes": [], "programs": [], "per_request": False}
    assert effect_reach_lines({"effect_reach": local}) == ["None: everything this command does stays in the box."]
    opaque = {
        "status": "ok",
        "classes": [],
        "programs": [{"program": "python3", "classes": [], "per_request": True}],
        "per_request": True,
    }
    (line,) = effect_reach_lines({"effect_reach": opaque})
    assert "(python3)" in line
    assert "broker names the class of each request" in line


def test_command_test_output_has_no_reach_section() -> None:
    assert effect_reach_lines({"status": "no_match"}) == []
    text = plain_text_command_inspection({"status": "no_match", "command": "ls", "classification": {}})
    assert "enforced mode" not in text
    reach = {"status": "ok", "classes": PUSH["classes"], "programs": [], "per_request": False}
    text = plain_text_command_inspection(
        {"status": "no_match", "command": "git push", "classification": {}, "effect_reach": reach}
    )
    expected = "git.push.force (held-crossing); git.push.routine (routine-crossing)"
    assert f"Effect classes in enforced mode: {expected}" in text
