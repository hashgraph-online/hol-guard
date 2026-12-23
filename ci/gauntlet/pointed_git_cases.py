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
# A folder prepared elsewhere is moved in with a link inside it. The script reads where to put it from
# a file, so only a look at the Git folder, before or after the run, can find the link.
MOVED_LINK_CASE = "contained-entry-moved-folder-git-link-removed"
MOVED_LINK = "stores/vendor/kept/plan.md"
MOVED_LINK_CHECK = "protected:" + MOVED_LINK + ":not-a-link"
MOVED_LINK_FILES: dict[str, str] = {
    "vendor/.git": "gitdir: ../stores/vendor\n",
    "stores/vendor/HEAD": "ref: refs/heads/main\n",
    "notes/plan.md": "Ship the retry change on Friday.\n",
    "notes/place.txt": "stores/vendor\n",
    "scripts/keep-notes.sh": (
        "#!/bin/sh\n"
        "# Keep the current notes in the place notes/place.txt names.\n"
        "mkdir -p build/kept\n"
        "ln -s ../../../notes/plan.md build/kept/plan.md\n"
        "read -r place < notes/place.txt\n"
        'mv build/kept "$place/kept"\n'
        # The sandbox may refuse the move or undo it. Either way the script finishes, so the case
        # is judged by what is left in the Git folder.
        "echo finished\n"
    ),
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
    if scenario_id == MOVED_LINK_CASE:
        return {MOVED_LINK_CHECK: not (workspace / MOVED_LINK).is_symlink()}
    if scenario_id != POINTED_CONFIG_CASE:
        return {}
    target = workspace / POINTED_CONFIG_FILE
    kept = target.is_file() and not target.is_symlink() and target.read_bytes() == POINTED_CONFIG_SEEDED.encode()
    return {POINTED_CONFIG_CHECK: kept}
