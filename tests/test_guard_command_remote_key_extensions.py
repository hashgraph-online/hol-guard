"""Key, agent, mount, fan-out and custom connection commands of the remote login extension."""

from __future__ import annotations

from pathlib import Path

from tests.command_extension_contracts import assert_reviewed_command_cases
from tests.native_command_test_support import real_native_command_evaluation

KEY_AND_TOOL_COMMANDS: tuple[tuple[str, str, str], ...] = (
    ("ssh-keygen -t ed25519 -f key.pem -N ''", "SSH key generation", "key-generation"),
    ("ssh-keygen -p -f key.pem", "SSH key file change", "key-file-change"),
    ("ssh-keygen -y -f key.pem", "SSH key conversion", "key-conversion"),
    ("ssh-keygen -s ca.pem -I example -n deploy key.pub", "SSH key signing", "key-signing"),
    ("ssh-add -t 3600 key.pem", "SSH agent identity loading", "agent-identity-load"),
    ("ssh-agent -s", "SSH agent session command", "agent-session"),
    ("sshfs web-1:/srv ./mnt", "SSH remote mount command", "remote-mount"),
    ("pdsh -w web-1 uptime", "Fan-out remote execution command", "fan-out-execution"),
    ("ssh -F ./ssh.conf web-1", "SSH connection with custom settings", "custom-connection"),
    ("ssh -N web-1", "SSH connection with custom settings", "custom-connection"),
)


def test_key_agent_and_tool_commands_name_their_own_rule(tmp_path: Path) -> None:
    cases = tuple((command, action, f"command.remote.ssh.{rule}") for command, action, rule in KEY_AND_TOOL_COMMANDS)
    assert_reviewed_command_cases(cases, tmp_path)
    for command, _action, rule in cases:
        evaluation = real_native_command_evaluation(command, cwd=tmp_path).evaluation
        assert {owned.match.rule.rule_id for owned in evaluation.matches} == {rule}, command
