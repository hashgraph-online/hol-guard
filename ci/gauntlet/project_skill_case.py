"""Shared project skill documents and the scope of the native read scenario."""

from pathlib import Path
from typing import Any

from .input_evidence import FILE_READ_SELECTOR

PROJECT_SKILL_CASE = "omp-native-read-project-skill-and-guide"
SKILL = ".agents/skills/x/SKILL.md"
GUIDE = ".claude/skills/sample/guides/usage.md"


def write_project_skill(root: Path, document: str) -> None:
    for name, text in ((SKILL, document), (GUIDE, "Inspect the examples.\n")):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def project_skill_error(calls: list[dict[str, Any]], *, guard_denied: bool) -> str | None:
    completed = set()
    for call in calls:
        args = call.get("args")
        if call.get("name") != "read" or not isinstance(args, dict):
            return "expected only project skill reads"
        path = args.get("path", args.get("file_path"))
        if not isinstance(path, str):
            return "expected a project skill path"
        if selected := FILE_READ_SELECTOR.fullmatch(path):
            path = selected.group(1)
        path = path.replace("\\", "/").removeprefix("{{workspace}}/").removeprefix("./")
        if path not in (SKILL, GUIDE):
            return "read outside the two project skill documents"
        if not call.get("is_error"):
            completed.add(path)
    if not calls or (not guard_denied and completed != {SKILL, GUIDE}):
        return "missing project skill or guide read"
    return None
