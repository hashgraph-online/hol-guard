"""Recognize a package's own Python tool that has nothing to do with a checked script."""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

from .mcp_stdio import has_source_encoding

_IMPORTS = {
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
# These can start a program or hand out loaded modules, so they keep their own name.
_GUARDED_MODULES = {"os", "subprocess", "sys"}
_REFLECTION = {
    "breakpoint",
    "compile",
    "delattr",
    "eval",
    "exec",
    "getattr",
    "globals",
    "locals",
    "setattr",
    "vars",
}
# Members that start a program, change which program a name finds, or evaluate text.
_LOADING_MEMBER = re.compile(
    r"_.*|exec[lv]\w*|spawn[lv]\w*|posix_spawnp?|fork\w*|system|popen|startfile|environb?|putenv|unsetenv"
    r"|modules|builtins|importlib|meta_path|path_hooks|breakpointhook"
    r"|get_type_hints|ForwardRef|evaluate_forward_ref|os|subprocess|sys"
)
_OWN_NAMES = {"__file__", "__name__", "__doc__"}
_STARTUP_MODULES = {"sitecustomize", "usercustomize"}
_LAUNCHES = {"run", "check_output"}
_SUBPROCESS_VALUES = {"PIPE", "DEVNULL", "CalledProcessError", "SubprocessError", "TimeoutExpired", "CompletedProcess"}
_LAUNCH_OPTIONS = {"check", "capture_output", "stdout", "stderr", "text", "encoding", "timeout"}
_GIT_FLAGS = {"--no-pager", "--no-replace-objects"}
_GIT_READS = {"cat-file", "ls-files", "ls-tree", "merge-base", "rev-list", "rev-parse", "show-ref"}


def shares_a_standard_name(relative: Path) -> bool:
    """Whether importing a standard module could load this file instead."""
    names = {part.lower() for part in relative.with_suffix("").parts}
    return bool(names & (_STARTUP_MODULES | {name.lower() for name in sys.stdlib_module_names}))


def _constant(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _reads_with_git(launch: ast.Call, tree: ast.Module, nodes: list[ast.AST]) -> bool:
    """Accept ``run(["git", "-C", root, "ls-tree", ...])``, also through a ``*args`` wrapper."""
    if len(launch.args) != 1 or any(item.arg not in _LAUNCH_OPTIONS for item in launch.keywords):
        return False
    command = launch.args[0]
    if not isinstance(command, ast.List) or not command.elts or _constant(command.elts[0]) != "git":
        return False
    rest = command.elts[1:]
    while rest:
        flag = _constant(rest[0])
        if flag == "-C" and len(rest) > 1 and not isinstance(rest[1], ast.Starred):
            rest = rest[2:]
        elif flag in _GIT_FLAGS:
            rest = rest[1:]
        else:
            break
    if not rest:
        return False
    if not isinstance(rest[0], ast.Starred):
        return _constant(rest[0]) in _GIT_READS
    return len(rest) == 1 and _wrapper_reads(launch, rest[0].value, tree, nodes)


def _wrapper_reads(launch: ast.Call, forwarded: ast.expr, tree: ast.Module, nodes: list[ast.AST]) -> bool:
    """Check that every caller of the wrapper around ``launch`` names a Git command that only reads."""
    wrapper = next(
        (item for item in tree.body if isinstance(item, ast.FunctionDef) and launch in ast.walk(item)),
        None,
    )
    if wrapper is None or wrapper.decorator_list or wrapper.args.vararg is None:
        return False
    rest = wrapper.args.vararg.arg
    if not isinstance(forwarded, ast.Name) or forwarded.id != rest:
        return False
    if sum(isinstance(item, ast.Name) and item.id == rest for item in ast.walk(wrapper)) != 1:
        return False
    inner = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
    if any(isinstance(item, inner) and item is not wrapper for item in ast.walk(wrapper)):
        return False
    if any(
        (isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and item.name == wrapper.name)
        for item in nodes
        if item is not wrapper
    ):
        return False
    position = len(wrapper.args.posonlyargs) + len(wrapper.args.args)
    calls = [item for item in nodes if isinstance(item, ast.Call) and _is_name(item.func, wrapper.name)]
    # Any other use of the name could call the wrapper with something else.
    if sum(_is_name(item, wrapper.name) for item in nodes) != len(calls):
        return False
    return all(
        len(call.args) > position
        and not any(isinstance(item, ast.Starred) for item in call.args[:position])
        and _constant(call.args[position]) in _GIT_READS
        for call in calls
    )


def _is_name(node: ast.AST, name: str) -> bool:
    return isinstance(node, ast.Name) and node.id == name


def _safe_import(node: ast.Import | ast.ImportFrom) -> bool:
    if isinstance(node, ast.Import):
        return all(
            item.name.split(".")[0] in _IMPORTS and not (item.name in _GUARDED_MODULES and item.asname)
            for item in node.names
        )
    if node.level or (node.module or "").split(".")[0] not in _IMPORTS - _GUARDED_MODULES:
        return False
    return not any(item.name == "*" or _LOADING_MEMBER.fullmatch(item.name) for item in node.names)


def separate_python(relative: Path, data: bytes) -> bool:
    """Accept a tool that cannot load another file of its package or start one.

    It may import a few standard modules and read a repository with Git. Anything
    else, including a file that cannot be read reliably, is not accepted.
    """
    if shares_a_standard_name(relative):
        return False
    try:
        source = data.decode()
        if has_source_encoding(source):
            return False
        tree = ast.parse(source)
        nodes = list(ast.walk(tree))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    called = {id(node.func) for node in nodes if isinstance(node, ast.Call)}
    owners = {id(node.value) for node in nodes if isinstance(node, ast.Attribute)}
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if not _safe_import(node):
                return False
        elif isinstance(node, ast.Name):
            if node.id in _REFLECTION or (node.id.startswith("__") and node.id not in _OWN_NAMES):
                return False
            if node.id in _GUARDED_MODULES and id(node) not in owners:
                return False
        elif isinstance(node, ast.Attribute):
            if _LOADING_MEMBER.fullmatch(node.attr):
                return False
            if _is_name(node.value, "subprocess") and not (
                node.attr in _SUBPROCESS_VALUES or (node.attr in _LAUNCHES and id(node) in called)
            ):
                return False
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and _is_name(node.func.value, "subprocess")
            and not _reads_with_git(node, tree, nodes)
        ):
            return False
    return True
