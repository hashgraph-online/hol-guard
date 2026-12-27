"""Decoder contracts for bounded native pre-tool results."""

import pytest

from codex_plugin_scanner.guard.native_hook_edge import _decode_edge
from codex_plugin_scanner.guard.native_pretool import _decode_pre_tool, _model_answers_command
from tests.native_pretool_edge_fixtures import _edge, _sync_receipt


@pytest.mark.parametrize("harness", ("claude-code", "codex", "cline", "cursor", "copilot", "grok", "zcode", "devin"))
def test_generic_result_decoder_accepts_supported_harnesses(harness: str) -> None:
    edge = _edge(harness, "PreToolUse", "unknown")
    assert _decode_edge(edge) == edge
    result = edge["result"]
    assert isinstance(result, dict)
    assert _decode_pre_tool(result, command="ignored") == result


@pytest.mark.parametrize("operation", ["set", "read"])
def test_bounded_host_task_metadata_decodes_at_the_transport_edge(operation: str) -> None:
    edge = _edge("claude-code", "PreToolUse", "harness")
    result = edge["result"]
    assert isinstance(result, dict)
    action = result["action"]
    assert isinstance(action, dict)
    action["operation"] = operation
    result.update(
        decision="allow",
        policy_action="allow",
        minimum_action="allow",
        explicitly_benign=True,
        reason_code="native_agent_task_metadata",
    )
    _sync_receipt(edge)
    assert _decode_edge(edge) == edge
    assert _decode_pre_tool(result, command="ignored") == result


def _legacy_reply(**overrides: object) -> dict[str, object]:
    reply: dict[str, object] = {
        "decision": "deny",
        "minimum_action": "require-reapproval",
        "reason_code": "native_git_execution_context_review",
        "reason": "Synthetic git execution context needs review.",
        "explicitly_benign": False,
        "command_model": {"normalized_text": "git status"},
    }
    reply.update(overrides)
    return reply


@pytest.mark.parametrize("native_action", ["require-reapproval", "sandbox-required"])
def test_review_tier_native_actions_keep_their_floor(native_action: str) -> None:
    decoded = _decode_pre_tool(_legacy_reply(minimum_action=native_action), command="git status")
    assert decoded is not None
    assert decoded["minimum_action"] == native_action
    assert decoded["decision"] == "deny"


@pytest.mark.parametrize("native_action", ["require-reapproval", "sandbox-required"])
def test_review_tier_native_actions_never_decode_as_allow(native_action: str) -> None:
    reply = _legacy_reply(decision="allow", minimum_action=native_action)
    assert _decode_pre_tool(reply, command="git status") is None


def test_unknown_native_actions_still_fail_safe() -> None:
    assert _decode_pre_tool(_legacy_reply(minimum_action="escalate"), command="git status") is None


def _inline_reply(text: str, confidence: str = "exact") -> dict[str, object]:
    return _legacy_reply(
        minimum_action="review",
        reason_code="native_command_review_required",
        command_model={"normalized_text": text, "confidence": confidence},
    )


@pytest.mark.parametrize(
    "command",
    [
        "bash -c 'ssh web-1 uptime'",
        "sh -c 'ssh web-1 uptime'",
        'dash -c "ssh web-1 uptime"',
        "bash -ec 'ssh web-1 uptime'",
        "bash -ce 'ssh web-1 uptime'",
        "bash -e +x -O extglob -c 'ssh web-1 uptime'",
        "bash -o pipefail -c ' ssh web-1 uptime '",
        "bash --norc -euo pipefail -c 'ssh web-1 uptime'",
    ],
)
def test_a_reply_about_an_inline_shell_script_answers_the_shell_command(command: str) -> None:
    reply = _inline_reply("ssh web-1 uptime")
    assert _decode_pre_tool(reply, command=command) == reply


@pytest.mark.parametrize(
    "command",
    [
        "ssh web-2 uptime",
        "bash -c 'ssh web-2 uptime'",
        "bash -c 'ssh web-1 uptime; rm -rf build'",
        "bash -c 'ssh web-1 uptime' extra",
        "bash 'ssh web-1 uptime'",
        "bash -c 'rm -rf build' -c 'ssh web-1 uptime'",
        "bash run.sh -c 'ssh web-1 uptime'",
        "bash -- run.sh -c 'ssh web-1 uptime'",
        "bash -s -- -c 'ssh web-1 uptime'",
        "bash --rcfile run.sh -c 'ssh web-1 uptime'",
        "bash -oc 'ssh web-1 uptime'",
        "bash -co 'ssh web-1 uptime'",
        "bash -co pipefail 'ssh web-1 uptime'",
        "bash +c 'ssh web-1 uptime'",
        "bash -o posix -c 'ssh web-1 uptime'",
        "bash -O expand_aliases -c 'ssh web-1 uptime'",
        "bash -O pipefail -c 'ssh web-1 uptime'",
        "bash '-e -c' 'ssh web-1 uptime'",
        "/bin/sh -c 'ssh web-1 uptime'",
        "bash --rcfile -c 'ssh web-1 uptime'",
        "bash --init-file -c 'ssh web-1 uptime'",
        "bash -ic 'ssh web-1 uptime'",
        "bash -c 'ssh web-1 uptime';rm",
        "bash -c 'ssh web-1 uptime'>out.txt",
        "bash -c 'ssh web-1 uptime' & rm build",
        "bash -c 'ssh web-1 uptime'\nrm build",
        "bash -c",
        "bash --rcfile-c 'ssh web-1 uptime'",
        "python3 -c 'ssh web-1 uptime'",
        "echo -c 'ssh web-1 uptime'",
        "zsh -c 'ssh web-1 uptime'",
        "sudo bash -c 'ssh web-1 uptime' | sh",
        "bash -c 'ssh web-1 uptime",
    ],
)
def test_a_reply_about_another_command_is_still_refused(command: str) -> None:
    assert _decode_pre_tool(_inline_reply("ssh web-1 uptime"), command=command) is None


def test_an_uncertain_reply_must_name_the_whole_command() -> None:
    reply = _inline_reply("ssh web-1 uptime", confidence="uncertain")
    assert _decode_pre_tool(reply, command="bash -c 'ssh web-1 uptime'") is None


@pytest.mark.parametrize(
    ("command", "text"),
    [("bash -c ;", ";"), ("bash -c ''", ""), ("bash -c '  '", ""), ("bash -c ls;rm", "ls;rm")],
)
def test_a_reply_cannot_name_an_operator_or_an_empty_script(command: str, text: str) -> None:
    assert not _model_answers_command({"normalized_text": text, "confidence": "exact"}, command)
