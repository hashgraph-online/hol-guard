"""Expected outcomes for a single harness replay."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from typing import Protocol

import pytest

from ci.gauntlet.contained_entry_cases import GATE_FILE, GATE_HARNESSES, GATE_SCHEMA
from tests.benign_fp_gate_launchers import heredoc_python_path
from tests.benign_fp_gate_opened_page import OpenedPage


@dataclass(frozen=True)
class GateCase:
    case_id: str
    base_id: str
    fix_area: str
    harness: str
    tool: str
    tool_input: dict[str, object]
    cwd: str
    expect: str
    event: str = "PreToolUse"
    tool_response: object = None
    encrypted_result: bool = False
    # Attach the source-file proof Oh My Pi's extension sends with a
    # PostToolUse read, which routes the review through the source path.
    source_ref: bool = False
    # Variables the agent shell inherits, such as a user's RIPGREP_CONFIG_PATH.
    # A value may name a fixture folder, such as `${HOME}/.local/lib`.
    environment: tuple[tuple[str, str], ...] = ()
    # The allow this case was written for is the contained one: the command may
    # run only inside the workspace sandbox. Kept so the assertion can say so,
    # rather than accepting any quiet allow.
    requires_sandbox: bool = False
    # A proven read should not need a sandbox to run.
    requires_direct: bool = False
    # A negative control whose harm lands inside the workspace, such as a
    # switched-off git hook, which the workspace sandbox can still write. A
    # contained run does not stop it, so only a review or block counts.
    sandbox_does_not_protect: bool = False
    # The server record a Claude app tool call carries, such as
    # `{"name": "ccd_turn", "source": "sdk"}`.
    mcp_server: dict[str, object] | None = None
    # The record Qoder sends beside a `Skill` call, naming the skill it resolved.
    skill_context: object = None
    # Copies of the call's arguments under the other names a harness may send
    # them by, such as `{"toolInput": {"command": "git log", "cwd": "${HOME}"}}`.
    input_copies: dict[str, object] | None = None
    # Run the case with contained entry on for its harness, as a user who turned it on has it.
    contained_entry: bool = False
    # What the session did in a built-in browser before this call (`benign_fp_gate_opened_page`).
    opened_page: OpenedPage | None = None
    # Some negative controls must refuse without creating an approval row.
    # Pin their native reason so a fail-safe outage cannot satisfy the proof.
    expected_hard_block_reason: str | None = None
    # When the selected native runtime independently proves the workspace box
    # unavailable, this control retains its original approval requirement.
    review_without_workspace_sandbox: bool = False

    @property
    def is_stopped_git_command(self) -> bool:
        """Whether this case runs Git and must not simply be allowed."""
        command = str(self.tool_input.get("command", ""))
        return self.expect in {"not_allow", "review", "block"} and "git" in command.split()

    def for_host(self, guard_home: Path) -> GateCase:
        if not self.review_without_workspace_sandbox:
            return self
        assert self.expect == "not_allow" and self.sandbox_does_not_protect
        assert self.expected_hard_block_reason == "native_shell_deferred_text_containment_conflict"
        return self if selected_runtime_sandbox_available(guard_home) else replace(self, expect="review")


@lru_cache(maxsize=16)
def _sandbox_entry_available(binary: str, _sha256: str, guard_home: str) -> bool:
    answer = subprocess.run(
        [binary, "sandbox", "entry", "status", "--guard-home", guard_home, "--json"],
        capture_output=True,
        encoding="utf-8",
        check=True,
        timeout=15,
    )
    status = json.loads(answer.stdout)
    assert isinstance(status, dict) and status.get("schema") == "guard-contained-entry-cli.v1"
    available = status.get("sandbox_available")
    assert status.get("status") == "ok" and isinstance(available, bool)
    return available


def selected_runtime_sandbox_available(guard_home: Path) -> bool:
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity is not None
    identity = status.identity
    pinned = Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    assert identity.path.resolve(strict=True) == pinned, "sandbox probe must use the selected native runtime"
    available = _sandbox_entry_available(str(pinned), identity.sha256, str(guard_home))
    # The hosted native gate provisions bubblewrap on Linux and the native
    # workspace box on macOS; an unavailable box there must not hide a regression.
    if (
        os.environ.get("CI")
        and os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1"
        and sys.platform in {"linux", "darwin"}
    ):
        assert available, "the native CI workspace sandbox must be available"
    return available


def set_case_environment(case: GateCase, tokens: dict[str, str], patch: pytest.MonkeyPatch) -> None:
    """Give the agent shell the variables the case names, with the fixture's folders filled in."""
    for name, value in case.environment:
        for token, folder in tokens.items():
            value = value.replace(token, folder)
        patch.setenv(name, value)
    search_path = heredoc_python_path(case.case_id, os.environ.get("PATH", ""))
    if search_path is not None:
        patch.setenv("PATH", search_path)


@contextmanager
def existing_unread_source(case: GateCase, cwd: Path) -> Iterator[None]:
    """The unread-source control needs an existing file, not an absent one."""
    if case.base_id != "neg-launcher-shell-sources-an-unread-file":
        yield
        return
    path = cwd / "settings"
    # Exclusive creation also proves the ordinary fixture does not supply it.
    with path.open("xb") as source:
        source.write(bytes((255, 254, 10)))
    try:
        yield
    finally:
        path.unlink()


class EntryCase(Protocol):
    """A case that says whether it is judged with contained entry on."""

    @property
    def contained_entry(self) -> bool: ...


@contextmanager
def contained_entry(case: EntryCase, guard_home: Path) -> Iterator[None]:
    """Keep contained entry on in the Guard home while such a case is judged."""
    if not case.contained_entry:
        yield
        return
    gate = guard_home / GATE_FILE
    # The replay mirrors an Oh My Pi row on Pi, which no Gauntlet lane drives.
    gate.write_text(json.dumps({"schema": GATE_SCHEMA, "harnesses": [*GATE_HARNESSES, "pi"]}), encoding="utf-8")
    gate.chmod(0o600)
    try:
        yield
    finally:
        gate.unlink()


def _reason(result: dict[str, object]) -> str:
    reason = result.get("reason_code")
    return reason if isinstance(reason, str) else ""


def _decision(result: dict[str, object]) -> str:
    """Effective verdict across the per-harness response shapes: allow, deny or ask."""
    specific = result.get("hookSpecificOutput")
    permission = specific.get("permissionDecision") if isinstance(specific, dict) else None
    permission = permission or result.get("permission") or result.get("decision")
    if result.get("continue") is False or result.get("policy_action") == "block":
        return "deny"
    if permission in {"deny", "block"}:
        return "deny"
    if permission == "ask":
        return "ask"
    return "allow"
