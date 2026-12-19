"""OpenSSH multiplexing master and environment forwarding extension tests."""

from __future__ import annotations

from pathlib import Path

from tests.command_extension_contracts import (
    assert_reviewed_command_cases,
    assert_safe_command_cases,
)

PERSISTENT = ("Persistent SSH session command", "command.remote.ssh.persistent-session")
FORWARDING = ("SSH credential forwarding command", "command.remote.ssh.credential-forwarding")

SSH_SESSION_REVIEW_CASES: tuple[tuple[str, str, str], ...] = (
    ("ssh -M -S /tmp/example-ctl -fN host.example", *PERSISTENT),
    ("ssh -oControlPersist=10m host.example", *PERSISTENT),
    ("ssh -o 'ControlPersist = 10m' host.example", *PERSISTENT),
    ("ssh -o SendEnv='*' host.example", *FORWARDING),
    ("ssh -o SendEnv=none -o SendEnv='*' host.example", *FORWARDING),
    ("ssh -o SetEnv=EXAMPLE_TOKEN=example-value host.example", *FORWARDING),
    ("ssh -o 'SetEnv EXAMPLE_TOKEN=example-value' host.example", *FORWARDING),
    ("ssh -o SendEnv='*' host.example true -O", *FORWARDING),
)

SSH_SESSION_SAFE_COMMANDS: tuple[str, ...] = (
    "ssh -o ControlMaster=auto -o ControlPath=/tmp/example-ctl host.example",
    "ssh -o ControlPersist=no host.example",
    "ssh -O exit -S /tmp/example-ctl host.example",
    "ssh -O exit -o SendEnv=EXAMPLE_TOKEN -S /tmp/example-ctl host.example",
    "ssh -S /tmp/example-ctl -o SendEnv=EXAMPLE_TOKEN host.example -O exit",
)


def test_ssh_session_rules_feed_runtime_hooks(tmp_path: Path) -> None:
    assert_reviewed_command_cases(SSH_SESSION_REVIEW_CASES, tmp_path)


def test_ssh_session_control_requests_remain_safe(tmp_path: Path) -> None:
    assert_safe_command_cases(SSH_SESSION_SAFE_COMMANDS, tmp_path)
