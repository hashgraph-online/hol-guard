"""Oh My Pi provider configuration that routes the agent through the live relay."""

from __future__ import annotations

import json
from pathlib import Path

from .provider import InferenceRelay

DEFAULT_MAX_TOKENS = 8192
# Pinned reasoning spends output tokens before the tool call.
REASONING_MAX_TOKENS = 32768


def base_configuration(*, wait_for_tasks: bool = False) -> dict[str, object]:
    return {
        "launch": {"enabled": False},
        "async": {"enabled": not wait_for_tasks},
        "eval": {"py": False, "js": True},
        "dev": {"autoqa": False},
        "bash": {"autoBackground": {"enabled": False}},
    }


def model_configuration(base_url: str, reasoning_effort: str | None) -> dict:
    return {
        "providers": {
            "gauntlet-live": {
                "baseUrl": base_url,
                "api": "openai-completions",
                "auth": "none",
                "models": [
                    {
                        "id": "agent",
                        "name": "Guard Gauntlet live inference",
                        "reasoning": False,
                        "input": ["text"],
                        "contextWindow": 128000,
                        "maxTokens": DEFAULT_MAX_TOKENS if reasoning_effort is None else REASONING_MAX_TOKENS,
                    }
                ],
            }
        }
    }


def write_agent_configuration(
    path: Path,
    relay: InferenceRelay,
    *,
    wait_for_tasks: bool = False,
    memory_bank: bool = False,
    github_tool: bool = False,
    structured_tasks: bool = False,
    tool_call_loop_guard: bool = True,
) -> None:
    """Point the actual OMP provider at the transparent live relay.

    ``config.yml`` pins ``launch.enabled`` off so the bash schema stays the
    non-service variant: otherwise 18.11.3 advertises ``name``/``ready`` and the
    model materializes inert defaults that add notice lines to every output.
    Synchronous task scenarios must await delegated results before print mode
    exits. Async scenarios retain the SDK default to exercise wait itself.

    The `learn` tool exists only where auto-learn is on and a memory backend is
    live, so the memory scenarios turn both on. `local` keeps the bank inside
    the disposable agent directory; every other scenario leaves memory off so
    its own tool inventory is unchanged.

    `task.structured` is off in the SDK default, and the task schema then
    omits `outputSchema`/`schemaMode` entirely. Every task schema object ends in
    `"+": "delete"`, so a model-supplied `outputSchema` is stripped silently
    before the host sees the call: the scenario that asks for one must turn the
    setting on, and the rest keep the default so their task calls stay flat.

    The `github` tool needs both halves to exist in a session: this toggle, which
    is off by default, and a `gh` binary on `PATH`. Missing either one makes OMP
    reject `--tools=github` during argument validation, before any inference, as
    a tool that is unavailable in this session. The fixture supplies the `gh`
    stub, so only the scenarios that ask for the tool turn the toggle on and the
    rest keep their tool inventory unchanged.

    Oh My Pi's own tool-call loop guard steers the model away from the fifth
    identical call in a row, so a loop case never reaches the sixth call that
    Guard is meant to stop. Loop cases turn it off; every other scenario keeps
    the SDK default.

    Auto-QA (``dev.autoqa``, on by default since 19.x) adds a system-prompt line
    asking the model to run ``report_issue '<tool>: ...'`` through bash whenever a
    tool's output looks off. That command sends model-written text to the Oh My
    Pi maintainers, so Guard contains it like any unknown egress, and the
    contained shell has no such program. It is never part of a case, and a model
    that follows the line mid-case turns an ordinary run into a failed tool call
    that has nothing to do with the behaviour under test, so every case pins it off.

    Bash auto-background (``bash.autoBackground``, on by default) moves a shell
    call that runs past 60 s into a background job and tells the model to end
    its reply and wait for the result. Print mode exits when that reply ends, so
    the job's output never reaches the transcript and the case fails as if the
    command printed nothing. A contained test run on a loaded Windows host takes
    that long, so every case pins it off and waits for the call in place. A
    model that asks for ``async`` itself is unaffected.
    """
    path.mkdir(mode=0o700)
    # The eval scenario exercises the guarded JavaScript session-tool bridge;
    # Python/raw filesystem cells have a different admission contract.
    configuration = base_configuration(wait_for_tasks=wait_for_tasks)
    if memory_bank:
        configuration["autolearn"] = {"enabled": True, "autoContinue": False}
        configuration["memory"] = {"backend": "local"}
    if github_tool:
        configuration["github"] = {"enabled": True}
    if structured_tasks:
        configuration["task"] = {"structured": True}
    if not tool_call_loop_guard:
        configuration["model"] = {"toolCallLoopGuard": {"enabled": False}}
    (path / "config.yml").write_text(json.dumps(configuration), encoding="utf-8")
    # JSON is a YAML subset; this avoids another serialization dependency.
    models = model_configuration(relay.base_url, relay.reasoning_effort)
    (path / "models.yml").write_text(json.dumps(models, indent=2), encoding="utf-8")
