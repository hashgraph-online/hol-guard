"""A project and a linked worktree of it that borrows the installed dependencies.

``parcel-tracker`` holds an installed ``node_modules`` with more entries than a listing
walk inspects. ``parcel-tracker-fix`` is a worktree of it whose ``node_modules`` is a
link to that folder, as agents set one up to skip a second install. Each worktree holds
an ignored ``.env.local``, so a Glob is proven from the names its pattern selects.

``parcel-tracker-loose`` borrows from a folder with no ``package.json`` beside it, so
nothing says the folder is a project's dependencies and its Globs keep their review.
Every file is synthetic.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

# One folder past the 20,000 entries a listing walk reads.
PACKAGES = 21
FILES_PER_PACKAGE = 1_000


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _install(modules: Path) -> None:
    for package in range(PACKAGES):
        folder = modules / f"unit-{package}"
        folder.mkdir(parents=True)
        for index in range(FILES_PER_PACKAGE):
            (folder / f"part-{index}.js").touch()


def write_borrowed_dependencies_repo(home: Path, git: Callable[..., str]) -> None:
    project = home / "parcel-tracker"
    project.mkdir(parents=True)
    git(project, "init", "--quiet", "--initial-branch=main", home=home)
    _write(project / "README.md", "# parcel-tracker\n")
    _write(project / "package.json", '{"name": "parcel-tracker"}\n')
    _write(project / "src" / "index.ts", "export const ready = true;\n")
    # The bare name also covers the link, which Git treats as a file.
    _write(project / ".gitignore", "node_modules\n.env.local\n")
    git(project, "add", "-A", home=home)
    git(project, "commit", "--quiet", "-m", "parcel tracker base", home=home)
    _install(project / "node_modules")

    unowned = home / "unowned-install" / "node_modules"
    _install(unowned)
    for name, modules in (("fix", project / "node_modules"), ("loose", unowned)):
        worktree = home / f"parcel-tracker-{name}"
        git(project, "worktree", "add", "--quiet", "-b", name, str(worktree), home=home)
        _write(worktree / ".env.local", "APP_URL=http://localhost:3000\n")
        (worktree / "node_modules").symlink_to(modules, target_is_directory=True)
