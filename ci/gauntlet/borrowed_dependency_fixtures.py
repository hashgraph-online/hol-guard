"""A worktree beside the project that borrows a large installed dependency folder.

The main checkout holds an installed ``node_modules`` with more entries than a listing
walk reads. The worktree links to it, as an agent does to skip a second install, and
keeps an ignored ``.env.local``. Every project-wide glob there used to wait for a review.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from .backfill_fixtures import _commit

BORROWED_PACKAGES_CASE = "omp-native-glob-markdown-past-borrowed-dependencies"
# The main checkout and the worktree the case searches, below the fixture home.
MAIN_CHECKOUT = ("Code", "parcel-tracker")
WORKTREE = ("Code", "parcel-tracker-fix")


def add_borrowed_packages(home: Path, environment: dict[str, str], scenario_id: str | None) -> None:
    """Commit a project beside the workspace and a worktree that links its installed packages."""
    if scenario_id != BORROWED_PACKAGES_CASE:
        return
    main = home.joinpath(*MAIN_CHECKOUT)
    worktree = home.joinpath(*WORKTREE)
    files = {
        "README.md": "# parcel-tracker\n",
        "docs/routes.md": "# Routes\n",
        "package.json": '{"name": "parcel-tracker"}\n',
        "src/index.ts": "export const ready = true;\n",
        # The bare name also covers the link, which Git treats as a file.
        ".gitignore": "node_modules\n.env.local\n",
    }
    for relative, text in files.items():
        target = main / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    _commit(main, environment, list(files), ("init", "--quiet"))
    subprocess.run(
        ["git", "-C", str(main), "worktree", "add", "--quiet", "-b", "fix-routes", str(worktree)],
        env=environment,
        check=True,
        capture_output=True,
        timeout=15,
    )
    installed = main / "node_modules"
    for folder in range(21):
        package = installed / f"unit-{folder}"
        package.mkdir(parents=True)
        for index in range(1_000):
            (package / f"part-{index}.js").touch()
    (worktree / "node_modules").symlink_to(installed, target_is_directory=True)
    (worktree / ".env.local").write_text("APP_URL=http://localhost:3000\n", encoding="utf-8", newline="\n")
