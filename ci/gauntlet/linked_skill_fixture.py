"""A skill installed once and linked into another tool's skills folder.

Skill installers keep one copy under `~/.agents/skills` and write a link to it
in each harness's own `skills` folder. An agent that searches its skill
through that link reaches the shared copy, which only holds the skill document
and the helper it names.
"""

from __future__ import annotations

from pathlib import Path

LINKED_SKILL_CASE = "omp-native-search-linked-home-skill-folder"
SKILL_SEARCH_CASE = "omp-native-shell-searches-an-entered-skill-folder-and-a-tool-log"
HOME_SKILL_HELPERS_CASE = "omp-native-runs-home-skill-helpers"
LINKED_SKILL_CASES = (
    LINKED_SKILL_CASE,
    "omp-native-shell-enters-skill-folder-then-reads",
    HOME_SKILL_HELPERS_CASE,
    SKILL_SEARCH_CASE,
)
LINKED_SKILL_ROOT = ".review-cli/skills/review-loop"


def add_linked_skill(home: Path, scenario_id: str | None) -> None:
    """Install the shared skill and its link, for the cases that read it."""
    if scenario_id not in LINKED_SKILL_CASES:
        return
    shared = home / ".agents" / "skills" / "review-loop"
    (shared / "scripts").mkdir(parents=True, exist_ok=True)
    (shared / "SKILL.md").write_text(
        "---\nname: review-loop\n---\nRun scripts/check.sh first.\n", encoding="utf-8", newline="\n"
    )
    (shared / "scripts" / "check.sh").write_text("#!/bin/sh\necho check\n", encoding="utf-8", newline="\n")
    # What the skill's tooling leaves beside it once used: Finder state, a
    # compiled Python helper, Codex's display metadata and a helper run by name.
    for relative, text in (
        (".DS_Store", "inert finder check state\n"),
        ("scripts/lint.py", "print('check')\n"),
        ("scripts/__pycache__/lint.cpython-312.pyc", "inert compiled check\n"),
        ("agents/openai.yaml", "interface:\n  display_name: Review check\n"),
        ("scripts/review", "#!/bin/sh\necho check\n"),
    ):
        path = shared / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    if scenario_id == SKILL_SEARCH_CASE:
        # A log a tool wrote in its own folder of the user cache.
        log = home / ".cache" / "release-check" / "run.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text("check started\ncheck finished\n", encoding="utf-8", newline="\n")
    link = home / LINKED_SKILL_ROOT
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(shared, target_is_directory=True)
    # Guard follows the link only when nobody else may change a folder on
    # either path, so the fixture must not depend on the runner's umask.
    for folder in (shared, shared / "scripts", link.parent):
        owner_only_chain(home, folder)


def owner_only_chain(home: Path, folder: Path) -> None:
    """Clear group and other write on `home` and every folder down to `folder`."""
    current = home
    for part in (Path("."), *(Path(name) for name in folder.relative_to(home).parts)):
        current = current / part
        current.chmod(current.stat().st_mode & 0o7755)
