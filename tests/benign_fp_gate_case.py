"""Expected outcomes for a single harness replay."""

from __future__ import annotations

from dataclasses import dataclass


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
    # Some negative controls must refuse without creating an approval row.
    # Pin their native reason so a fail-safe outage cannot satisfy the proof.
    expected_hard_block_reason: str | None = None
