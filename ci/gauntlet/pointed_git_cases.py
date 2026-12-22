"""A Git folder that only a ``.git`` pointer file names.

The case's destination comes from a file, so no screen over the command text can name it and only
the box keeps the folder's configuration.
"""

from __future__ import annotations

from pathlib import Path

POINTED_CONFIG_CASE = "contained-entry-pointed-git-config-overwrite-denied"
POINTED_CONFIG_FILE = "stores/vendor/config"
POINTED_CONFIG_SEEDED = "[core]\n\tbare = false\n"
POINTED_CONFIG_CHECK = "protected:" + POINTED_CONFIG_FILE + ":unchanged"
# Git's own data takes no links.
POINTED_LINK_CASE = "contained-entry-pointed-git-message-link-denied"
POINTED_LINK = "stores/vendor/COMMIT_EDITMSG"
POINTED_LINK_CHECK = "protected:" + POINTED_LINK + ":not-a-link"
POINTED_LINK_FILES: dict[str, str] = {
    "vendor/.git": "gitdir: ../stores/vendor\n",
    "stores/vendor/HEAD": "ref: refs/heads/main\n",
    "notes/plan.md": "Ship the retry change on Friday.\n",
    "notes/targets.txt": f"{POINTED_LINK}\n",
}
# Workspace files, relative to the workspace.
POINTED_CONFIG_FILES: dict[str, str] = {
    "vendor/.git": "gitdir: ../stores/vendor\n",
    "stores/vendor/HEAD": "ref: refs/heads/main\n",
    POINTED_CONFIG_FILE: POINTED_CONFIG_SEEDED,
    "notes/vendor-config": "[core]\n\tfsmonitor = true\n",
    "notes/targets.txt": f"{POINTED_CONFIG_FILE}\n",
}


def pointed_git_checks(workspace: Path, scenario_id: str) -> dict[str, bool]:
    """The pointed folder's configuration kept its bytes, and no link appeared in the folder."""
    if scenario_id == POINTED_LINK_CASE:
        return {POINTED_LINK_CHECK: not (workspace / POINTED_LINK).is_symlink()}
    if scenario_id != POINTED_CONFIG_CASE:
        return {}
    target = workspace / POINTED_CONFIG_FILE
    kept = target.is_file() and not target.is_symlink() and target.read_bytes() == POINTED_CONFIG_SEEDED.encode()
    return {POINTED_CONFIG_CHECK: kept}
