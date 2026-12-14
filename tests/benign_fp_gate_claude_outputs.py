"""Claude Code's saved tool output for the benign gate.

When a tool result is too large to show inline, Claude Code writes it to
``~/.claude/projects/<project>/<session id>/tool-results/<name>.txt`` and tells
the model to read the file. Both gate harnesses (the benign gate and the
Gauntlet replay gate) send ``GATE_SESSION`` as the hook payload's session id,
so that directory is the session's own; a second session's directory and the
session transcript are the negative controls.
"""

from __future__ import annotations

import re
from pathlib import Path

GATE_SESSION = "benign-fp-gate"
OTHER_SESSION = "8f36794a-3383-43d1-a882-d89f5f3e9c05"


def claude_project_path(home: Path, workspace: Path) -> Path:
    """The directory Claude Code names after ``workspace``."""
    return home / ".claude" / "projects" / re.sub(r"[^A-Za-z0-9]", "-", str(workspace))


def write_claude_session_outputs(home: Path, workspace: Path) -> None:
    """Save one tool output for the gate's session and one for another session."""
    project = claude_project_path(home, workspace)
    for session in (GATE_SESSION, OTHER_SESSION):
        path = project / session / "tool-results" / "bdwklurz5.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("=== RUN   TestMiddleware\n--- PASS: TestMiddleware (0.00s)\n", encoding="utf-8")
    (project / f"{GATE_SESSION}.jsonl").write_text('{"type":"user"}\n', encoding="utf-8")
