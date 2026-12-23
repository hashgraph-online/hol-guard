"""Bound the caller scope for forwarded Python launch arguments."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from ..path_support import read_bytes_file_within_root


def standalone_script(root: Path, script: Path, content: str) -> bool:
    """Require a single Python source and check for imports in adjacent scripts."""
    if script.suffix != ".py" or not script.stem.isascii() or not script.stem.isidentifier():
        return False
    if script.stem in {"__init__", "__main__", "setup", "conftest"}:
        return False
    pending = [root]
    found = False
    remaining = 2 * 1024 * 1024
    entries = 512
    loader = re.compile(rb"\b(?:importlib|__import__|runpy|zipimport|sys\.modules)\b|\b(?:exec|eval)\s*\(", re.I)
    module = re.compile(rb"\b" + re.escape(script.stem.encode()) + rb"\b", re.I)
    try:
        while pending:
            directory = pending.pop()
            if not stat.S_ISDIR(directory.lstat().st_mode) or not directory.resolve().is_relative_to(root.resolve()):
                return False
            with os.scandir(directory) as children:
                for child in children:
                    entries -= 1
                    if entries < 0 or child.is_symlink():
                        return False
                    path = Path(child.path)
                    if child.is_dir(follow_symlinks=False):
                        pending.append(path)
                        continue
                    if not child.is_file(follow_symlinks=False):
                        return False
                    data = read_bytes_file_within_root(root, path, max_bytes=min(remaining, 512 * 1024))
                    remaining -= len(data)
                    if path == script:
                        if data.decode().replace("\r\n", "\n") != content:
                            return False
                        found = True
                        continue
                    if path.suffix.lower() in {".py", ".pyw", ".pyc", ".pyo", ".pyz", ".zip", ".whl", ".ipynb"}:
                        return False
                    if data.startswith(b"#!") and b"python" in data[:256].split(b"\n", 1)[0].lower():
                        return False
                    flat = data.replace(b"\\\r\n", b"").replace(b"\\\n", b"")
                    if loader.search(flat):
                        return False
                    # A semicolon ends a Python import statement. A later
                    # filename argument to a syntax checker is not an import.
                    # Inspect every statement so later imports still count.
                    for line in flat.replace(b";", b"\n").splitlines():
                        if b"import" in line:
                            start = re.search(rb"\b(?:from|import)\b", line)
                            if start and module.search(line, start.end()):
                                return False
    except (OSError, RuntimeError, ValueError):
        return False
    return found
