"""Bound the caller scope for forwarded Python launch arguments."""

from __future__ import annotations

import ast
import os
import re
import stat
from pathlib import Path

from ..path_support import read_bytes_file_within_root
from .separate_python import separate_python, shares_a_standard_name

# Only separate plain filename arguments from a literal syntax check. Keep
# the whole line for substitutions, nested quoting and compound commands.
_SYNTAX_CHECK = re.compile(
    rb"[ \t]*python(?:3(?:\.\d+)?)?[ \t]+-c[ \t]+"
    rb"'(?P<code>[^'\"$\\\x60\r\n]{1,2048})'[ \t]+[a-zA-Z0-9_./-]+\.py[ \t]*"
)


_SYNTAX_CHECK_AST = ast.dump(ast.parse("import ast, sys; ast.parse(open(sys.argv[1]).read())"))


def _literal_syntax_check(line: bytes) -> re.Match[bytes] | None:
    if len(line) > 4096:
        return None
    check = _SYNTAX_CHECK.fullmatch(line)
    if check is None:
        return None
    # An arbitrary prefix, extra import or another statement is not proof
    # that the trailing filename is only read as syntax-check input.
    try:
        if ast.dump(ast.parse(check.group("code").decode("ascii"))) == _SYNTAX_CHECK_AST:
            return check
    except (SyntaxError, UnicodeError, ValueError, RecursionError):
        pass
    return None


def standalone_script(root: Path, script: Path, content: str, *, separate_tools: bool = False) -> bool:
    """Check that no other file in the package imports this Python script.

    Any other Python file leaves that open, unless ``separate_tools`` accepts one
    that can neither load nor start the script.
    """
    if script.suffix != ".py" or not script.stem.isascii() or not script.stem.isidentifier():
        return False
    if script.stem in {"__init__", "__main__", "setup", "conftest"}:
        return False
    separate_tools = separate_tools and not shares_a_standard_name(Path(script.name))
    pending = [root]
    found = False
    siblings = 0
    relies_on_syntax_check = False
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
                    separate = separate_tools and path.suffix == ".py" and separate_python(path.relative_to(root), data)
                    if not separate and path.suffix.lower() in {
                        ".py",
                        ".pyw",
                        ".pyc",
                        ".pyo",
                        ".pyz",
                        ".zip",
                        ".whl",
                        ".ipynb",
                        ".so",
                        ".pyd",
                    }:
                        return False
                    if not separate and data.startswith(b"#!") and b"python" in data[:256].split(b"\n", 1)[0].lower():
                        return False
                    flat = data.replace(b"\\\r\n", b"").replace(b"\\\n", b"")
                    if loader.search(flat):
                        return False
                    siblings += 1
                    for line in flat.splitlines():
                        if b"import" in line:
                            start = re.search(rb"\b(?:from|import)\b", line)
                            if start and module.search(line, start.end()):
                                check = _literal_syntax_check(data.rstrip(b"\r\n"))
                                if check is None or module.search(line, start.end(), check.end("code")):
                                    return False
                                relies_on_syntax_check = True
    except (OSError, RuntimeError, ValueError):
        return False
    # Even an otherwise literal check can be sourced by another launcher
    # that redefines Python. Decide after visiting the entire package.
    return found and (not relies_on_syntax_check or siblings == 1)
