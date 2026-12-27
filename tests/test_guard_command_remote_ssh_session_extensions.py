"""OpenSSH multiplexing master and environment forwarding extension tests."""

from __future__ import annotations

from pathlib import Path

from tests.command_extension_contracts import (
    assert_reviewed_command_cases,
    assert_safe_command_cases,
)

PERSISTENT = ("Persistent SSH session command", "command.remote.ssh.persistent-session")
LOGIN = ("SSH remote execution command", "command.remote.ssh.interactive-login")
FORWARDING = ("SSH credential forwarding command", "command.remote.ssh.credential-forwarding")

SSH_SESSION_REVIEW_CASES: tuple[tuple[str, str, str], ...] = (
    ("ssh -M -S /tmp/example-ctl -fN host.example", *PERSISTENT),
    ("ssh -oControlPersist=10m host.example", *PERSISTENT),
    ("ssh -o 'ControlPersist = 10m' host.example", *PERSISTENT),
    ("ssh -o SendEnv='*' host.example", *FORWARDING),
    ("ssh -o SendEnv=none -o SendEnv='*' host.example", *FORWARDING),
    ("ssh -o SetEnv=EXAMPLE_TOKEN=example-value host.example", *FORWARDING),
    ("ssh -o 'SetEnv EXAMPLE_TOKEN=example-value' host.example", *FORWARDING),
    ("ssh -o SendEnv='*' -vl -G host.example", *FORWARDING),
)

# No shared session is left behind, so only the plain login rule matches.
SSH_SESSION_LOGIN_CASES: tuple[tuple[str, str, str], ...] = (
    ("ssh -o ControlMaster=auto -o ControlPath=/tmp/example-ctl host.example", *LOGIN),
    ("ssh -o ControlPersist=no host.example", *LOGIN),
)

SSH_SESSION_STATUS_CASES: tuple[tuple[str, str, str], ...] = (
    (
        "ssh -O exit -S /tmp/example-ctl host.example",
        "SSH client status command",
        "command.remote.ssh.client-status",
    ),
)

SSH_SESSION_SAFE_COMMANDS: tuple[str, ...] = (
    "ssh -O exit -o SendEnv=EXAMPLE_TOKEN -S /tmp/example-ctl host.example",
)


def test_ssh_session_rules_feed_runtime_hooks(tmp_path: Path) -> None:
    assert_reviewed_command_cases(SSH_SESSION_REVIEW_CASES + SSH_SESSION_LOGIN_CASES + SSH_SESSION_STATUS_CASES, tmp_path)


def test_ssh_session_control_requests_remain_safe(tmp_path: Path) -> None:
    assert_safe_command_cases(SSH_SESSION_SAFE_COMMANDS, tmp_path)
