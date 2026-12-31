"""Two checkouts whose `.venv` hard links its package files from a store, as `uv` does on Linux.

In ``linked-venv`` every linked file is listed in the package's ``RECORD``. In
``linked-venv-unlisted`` one linked name is not: it is a second name for a file
that no package installed, so the box must not be chosen as if it could read it.
``linked-venv-unlisted-repo`` is the same as a repository, which a session open
elsewhere can enter, with a Makefile that runs the environment's tests.
Every value is synthetic.
"""

from __future__ import annotations

import base64
import hashlib
import os
from collections.abc import Callable
from pathlib import Path


def linked_venv_path(home: Path) -> Path:
    return home / "Code" / "linked-venv"


def unlisted_venv_path(home: Path) -> Path:
    return home / "Code" / "linked-venv-unlisted"


def unlisted_venv_repo_path(home: Path) -> Path:
    return home / "Code" / "linked-venv-unlisted-repo"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _checkout(home: Path, root: Path, *, unlisted: bool) -> None:
    store = home / ".cache" / "demo-store" / root.name
    site = root / ".venv" / "lib" / "python3.12" / "site-packages"
    _write(root / "pyproject.toml", '[project]\nname = "demo-app"\nversion = "0.1.0"\n')
    _write(root / "tests" / "test_demo.py", "def test_demo():\n    assert True\n")
    _write(root / ".venv" / "pyvenv.cfg", "home = /usr/bin\nversion_info = 3.12.3\n")
    _write(root / ".venv" / "bin" / "pytest", "#!/bin/sh\nexit 0\n")
    (root / ".venv" / "bin" / "pytest").chmod(0o755)

    body = "VALUE = 1\n"
    _write(store / "__init__.py", body)
    (site / "demo_pkg").mkdir(parents=True)
    os.link(store / "__init__.py", site / "demo_pkg" / "__init__.py")
    digest = base64.urlsafe_b64encode(hashlib.sha256(body.encode()).digest()).rstrip(b"=").decode()
    _write(site / "demo_pkg-1.0.dist-info" / "RECORD", f"demo_pkg/__init__.py,sha256={digest},{len(body)}\n")
    if unlisted:
        _write(store / "notes.txt", "synthetic notes kept outside any package\n")
        os.link(store / "notes.txt", site / "demo_pkg" / "notes.txt")


def write_linked_venvs(home: Path, git: Callable[..., object]) -> None:
    _checkout(home, linked_venv_path(home), unlisted=False)
    _checkout(home, unlisted_venv_path(home), unlisted=True)
    repo = unlisted_venv_repo_path(home)
    _checkout(home, repo, unlisted=True)
    _write(repo / "Makefile", "check:\n\tpytest -q\n")
    git(repo, "init", "--quiet", "--initial-branch=main", home=home)
