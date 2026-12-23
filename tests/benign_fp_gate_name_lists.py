"""A checkout whose notes hold lists of file names, which ``xargs`` reads.

Each list names one file. The command never spells that name, so only a reader
of the list can tell an ordinary file from one a direct read is reviewed for.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

_FILES = {
    "docs/one.md": "First page.\n",
    "docs/two.md": "Second page.\n",
    ".env": "MODE=synthetic\n",
    "docs/design/brand-github-token.txt": "synthetic\n",
    "node_modules/example-pkg/.npmrc": "synthetic\n",
    "notes/pages.txt": "docs/one.md\ndocs/two.md\n",
    "notes/settings.txt": "docs/one.md\n.env\n",
    "notes/named.txt": "docs/design/brand-github-token.txt\n",
    "notes/outside.txt": "notes/shared.txt\n",
    "notes/package.txt": "notes/vendored.txt\n",
    "notes/leading-out.txt": "notes/linked.txt\n",
    "notes/above.txt": "../name-lists-shared.txt\n",
    "notes/unclosed.txt": "docs/one.md 'docs/two.md\n",
}


def name_lists_path(home: Path) -> Path:
    """Beside the fixture home, so no case that searches the home meets it."""
    return home.parent / "name-lists"


def write_name_lists(home: Path, git: Callable[..., str]) -> None:
    checkout = name_lists_path(home)
    for name, text in _FILES.items():
        path = checkout / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    outside = checkout.parent / "name-lists-shared.txt"
    outside.write_text("synthetic\n", encoding="utf-8")
    os.link(outside, checkout / "notes" / "shared.txt")
    os.link(checkout / "node_modules" / "example-pkg" / ".npmrc", checkout / "notes" / "vendored.txt")
    (checkout / "notes" / "linked.txt").symlink_to(outside)
    git(checkout, "init", "--quiet", "--initial-branch=main", home=home)
