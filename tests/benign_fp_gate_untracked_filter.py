"""A checkout whose untracked notes carry their own filter attributes.

The checkout defines ``filter.lfs.*`` in its own config, as
`git lfs install --local` does, so the filter exists whatever the global
config holds. The notes folder is not tracked, and its own
``.gitattributes`` sends every file in it through that filter. Diffing the tracked sources against a commit
never reads the notes, so the filter cannot run; only a command that adds
or compares untracked files on disk could reach it.
"""

from __future__ import annotations

from pathlib import Path

from tests.benign_fp_gate_git import _git
from tests.benign_fp_gate_projects import _write


def untracked_filter_app_path(home: Path) -> Path:
    return home / "Code" / "notes-app"


def write_untracked_filter_app(root: Path, home: Path) -> None:
    _write(root / "app" / "page.ts", "export const title = 'Notes';\n")
    _write(root / "src" / "store.ts", "export const items: string[] = [];\n")
    _git(root, "init", "--quiet", "--initial-branch=main", home=home)
    _git(root, "config", "filter.lfs.process", "git-lfs filter-process", home=home)
    _git(root, "config", "filter.lfs.required", "true", home=home)
    _git(root, "add", "-A", home=home)
    _git(root, "commit", "--quiet", "-m", "notes base", home=home)
    _write(root / "app" / "page.ts", "export const title = 'Team notes';\n")
    _write(root / "notes" / ".gitattributes", "* filter=lfs\n")
    _write(root / "notes" / "draft.md", "# Draft\n")
