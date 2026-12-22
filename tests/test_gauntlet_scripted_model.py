"""The loopback model that drives a real agent CLI with a case's own commands."""

from __future__ import annotations

import json
import urllib.request

import pytest

from ci.gauntlet.scripted_model import IDENTITY, ScriptedModel, chat_reply, responses_reply, scripted_provider


def _turn(*results: str) -> dict:
    messages = [{"role": "user", "content": "task"}]
    messages += [{"role": "tool", "content": text} for text in results]
    return {"messages": messages}


def test_each_turn_asks_for_the_next_command_then_stops():
    commands = ["cat notes.txt", "ls"]
    for done, command in enumerate(commands):
        call = chat_reply(_turn(*["ok"] * done), commands)["tool_calls"][0]["function"]
        assert (call["name"], json.loads(call["arguments"])) == ("bash", {"command": command})
    assert chat_reply(_turn("ok", "denied"), commands) == {"role": "assistant", "content": "Done."}


def test_the_model_streams_over_loopback_and_only_a_scripted_provider_is_redirected():
    provider = scripted_provider(8, 30)
    live = {"base_url": "https://example.org/v1", "model": "m", "identity": "live"}
    with ScriptedModel() as model:
        model.commands = ("ls",)
        assert model.settings(live) == live
        settings = model.settings(provider)
        assert settings["base_url"] == model.base_url and "scripted" not in settings
        assert settings["identity"] == IDENTITY and model.base_url.startswith("http://127.0.0.1:")
        request = urllib.request.Request(model.base_url + "/chat/completions", json.dumps(_turn()).encode())
        with urllib.request.urlopen(request, timeout=10) as response:
            events = [line[6:] for line in response.read().decode().splitlines() if line.startswith("data: ")]
    assert events[-1] == "[DONE]"
    assert json.loads(events[1])["choices"][0]["finish_reason"] == "tool_calls"


def test_codex_is_asked_for_each_command_over_the_responses_api():
    offered = {"tools": [{"name": "exec_command"}], "input": [{"type": "message"}]}
    call = responses_reply(offered, ["ls"])
    assert (call["name"], json.loads(call["arguments"])) == ("exec_command", {"cmd": "ls"})
    answered = {**offered, "input": [*offered["input"], {"type": "function_call_output"}]}
    assert responses_reply(answered, ["ls"])["type"] == "message"
    with pytest.raises(ValueError):
        responses_reply({"tools": [], "input": []}, ["ls"])
    with ScriptedModel() as model:
        model.commands = ("ls",)
        request = urllib.request.Request(model.base_url + "/responses", json.dumps(offered).encode())
        with urllib.request.urlopen(request, timeout=10) as response:
            events = [line for line in response.read().decode().splitlines() if line.startswith("event: ")]
    assert events[-1] == "event: response.completed"
