"""Bound the caller scope for forwarded Python launch arguments."""

from __future__ import annotations

import ast
import os
import re
import stat
import sys
from pathlib import Path

from ..path_support import read_bytes_file_within_root
from .mcp_stdio import has_source_encoding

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


_SIBLING_IMPORTS = {
    "argparse",
    "collections",
    "datetime",
    "hashlib",
    "json",
    "os",
    "pathlib",
    "re",
    "shutil",
    "stat",
    "subprocess",
    "sys",
    "tempfile",
    "textwrap",
    "time",
    "typing",
}
_REFLECTION = {"compile", "eval", "exec", "getattr", "globals", "locals", "vars"}
_STARTUP_MODULES = {"sitecustomize", "usercustomize"}


def _separate_python(relative: Path, data: bytes) -> bool:
    """Accept a script that cannot load the checked file or replace one of its modules."""
    names = {part.lower() for part in relative.with_suffix("").parts}
    if names & (_STARTUP_MODULES | {name.lower() for name in sys.stdlib_module_names}):
        return False
    try:
        source = data.decode()
        if has_source_encoding(source):
            return False
        nodes = list(ast.walk(ast.parse(source)))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    for node in nodes:
        if isinstance(node, ast.Import) and any(a.name.split(".")[0] not in _SIBLING_IMPORTS for a in node.names):
            return False
        if isinstance(node, ast.ImportFrom) and (
            node.level
            or (node.module or "").split(".")[0] not in _SIBLING_IMPORTS
            or any(a.name in {"*", "modules"} for a in node.names)
        ):
            return False
        if isinstance(node, ast.Name) and (
            node.id in _REFLECTION or (node.id.startswith("__") and node.id not in {"__file__", "__name__", "__doc__"})
        ):
            return False
        if isinstance(node, ast.Attribute) and (node.attr.startswith("__") or node.attr == "modules"):
            return False
    return True


def standalone_script(root: Path, script: Path, content: str) -> bool:
    """Check that no other file in the package imports this Python script."""
    if script.suffix != ".py" or not script.stem.isascii() or not script.stem.isidentifier():
        return False
    if script.stem in {"__init__", "__main__", "setup", "conftest"}:
        return False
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
                    separate = path.suffix == ".py" and _separate_python(path.relative_to(root), data)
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
