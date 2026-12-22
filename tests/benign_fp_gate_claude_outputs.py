"""Saved tool output of Claude Code and Grok for the benign gate.

When a tool result is too large to show inline, Claude Code writes it to
``~/.claude/projects/<project>/<session id>/tool-results/<name>.txt`` and tells
the model to read the file. Both gate harnesses (the benign gate and the
Gauntlet replay gate) send ``GATE_SESSION`` as the hook payload's session id,
so that directory is the session's own; a second session's directory and the
session transcript are the negative controls.

Grok saves a command's output the same way, in
``~/.grok/sessions/<folder>/<session id>/terminal/<call>.log``, and files its
memory notes in ``~/.grok/memory-v2``, beside its login and chat histories.

Qoder spills output to
``~/.qoder/tmp/<project>/tool-outputs/session-<session id>/<call>.output``.
"""

from __future__ import annotations

import re
from pathlib import Path

GATE_SESSION = "benign-fp-gate"
OTHER_SESSION = "8f36794a-3383-43d1-a882-d89f5f3e9c05"


def claude_project_path(home: Path, workspace: Path) -> Path:
    """The directory Claude Code names after ``workspace``."""
    return home / ".claude" / "projects" / re.sub(r"[^A-Za-z0-9]", "-", str(workspace))


def qoder_outputs_path(home: Path, workspace: Path) -> Path:
    """The folder Qoder spills tool output into for ``workspace``."""
    return home / ".qoder" / "tmp" / claude_project_path(home, workspace).name / "tool-outputs"


def write_claude_session_outputs(home: Path, workspace: Path) -> None:
    """Save one tool output for the gate's session and one for another session."""
    project = claude_project_path(home, workspace)
    for session in (GATE_SESSION, OTHER_SESSION):
        path = project / session / "tool-results" / "bdwklurz5.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("=== RUN   TestMiddleware\n--- PASS: TestMiddleware (0.00s)\n", encoding="utf-8")
    (project / f"{GATE_SESSION}.jsonl").write_text('{"type":"user"}\n', encoding="utf-8")
    for session in (GATE_SESSION, OTHER_SESSION):
        path = qoder_outputs_path(home, workspace) / f"session-{session}" / "b02h3bvjq.output"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("--- FAIL: TestRoute (0.00s)\n", encoding="utf-8")
    _write_grok_home(home)


def _write_grok_home(home: Path) -> None:
    """File Grok's memory notes and one saved command output per session."""
    topics = "memory-v2/workspaces/acme-1a2b/topics"
    files = {
        f"{topics}/runner.md": "# Runner\nThe runner keeps one lane per project.\n",
        f"{topics}/release.md": "# Release\nRelease notes start from the merged titles.\n",
        f"sessions/app-portal/{GATE_SESSION}/chat_history.jsonl": '{"type":"user"}\n',
        "auth.json": "{}\n",
    }
    for session in (GATE_SESSION, OTHER_SESSION):
        files[f"sessions/app-portal/{session}/terminal/call-01ab.log"] = "--- PASS: TestMiddleware (0.00s)\n"
    for relative, text in files.items():
        path = home / ".grok" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
