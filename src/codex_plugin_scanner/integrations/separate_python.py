"""Recognize a package's own Python tool that has nothing to do with a checked script."""

from __future__ import annotations

import ast
import builtins
import sys
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

from .mcp_stdio import has_source_encoding

_MAX_BYTES = 64 * 1024
_IMPORTS = {"argparse", "datetime", "hashlib", "json", "pathlib", "re", "subprocess", "sys"}
_IMPORTED_NAMES = {
    "datetime": {"date", "datetime", "timedelta", "timezone"},
    "hashlib": {"sha256", "sha512"},
    "json": {"dump", "dumps", "load", "loads"},
    "pathlib": {"Path", "PurePath", "PurePosixPath"},
}
# These can start a program or hand out loaded modules, so they keep their own name.
_GUARDED_MODULES = {"subprocess", "sys"}
_BUILTIN_WORDS = (
    "ArithmeticError AssertionError AttributeError EOFError Exception False FileExistsError FileNotFoundError"
    " IndexError KeyError KeyboardInterrupt LookupError None NotImplementedError OSError PermissionError RuntimeError"
    " StopIteration SystemExit True TypeError UnicodeDecodeError UnicodeError ValueError __doc__ __file__ __name__"
    " abs all any bool bytes dict enumerate exit filter float frozenset int isinstance iter len list map max min next"
    " print range repr reversed round set sorted str sum tuple zip"
)
_BUILTINS = set(_BUILTIN_WORDS.split())
_OTHER_NAMES = set(dir(builtins)) | {"copyright", "credits", "help", "license", "quit"}
# Members of the modules above and of plain values. None of them leads to a loaded
# module, a frame, a namespace or a way to start a program. Of the ways to write a file
# only ``write_bytes`` is here, for a tool that copies files into its package.
_MEMBER_WORDS = (
    "ArgumentParser ArgumentTypeError add_argument add_mutually_exclusive_group add_parser add_subparsers error"
    " parse_args"
    " JSONDecodeError dump dumps load loads"
    " sha256 sha512 hexdigest digest update"
    " DOTALL IGNORECASE MULTILINE VERBOSE compile end escape findall finditer fullmatch group groups match search span"
    " start sub"
    " Path PurePosixPath absolute as_posix chmod exists glob is_absolute is_dir is_file is_relative_to is_symlink"
    " iterdir joinpath mkdir name parent parents parts read_bytes read_text relative_to resolve rglob st_mode"
    " st_size stat stem suffix unlink with_name with_suffix write_bytes"
    " argv buffer close exit flush read readline readlines stderr stdin stdout write returncode"
    " date datetime fromisoformat isoformat now strftime timedelta timezone utc"
    " add append clear copy count decode difference discard encode endswith extend get index insert intersection"
    " issubset items join keys lower lstrip partition pop remove removeprefix removesuffix replace reverse rpartition"
    " rsplit rstrip setdefault sort split splitlines startswith strip title union upper values"
)
_MEMBERS = set(_MEMBER_WORDS.split())
# Each of these can put a file where a later import would find it.
_PLACES_A_FILE = {"replace", "write_bytes"}
_STARTUP_MODULES = {"sitecustomize", "usercustomize"}
_LAUNCHES = {"run", "check_output"}
_SUBPROCESS_VALUES = {"PIPE", "DEVNULL", "CalledProcessError", "SubprocessError", "TimeoutExpired", "CompletedProcess"}
_LAUNCH_OPTIONS = {"check", "capture_output", "stdout", "stderr", "text", "encoding", "timeout"}
_GIT_FLAGS = {"--no-pager", "--no-replace-objects"}
# Whatever else is on the command line, these start no filter, hook or signature check.
_GIT_READS = {"ls-tree", "merge-base", "rev-parse", "show-ref"}
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def shares_a_standard_name(relative: Path) -> bool:
    """Whether importing a standard module could load this file instead."""
    names = {part.lower() for part in relative.with_suffix("").parts}
    return bool(names & (_STARTUP_MODULES | {name.lower() for name in sys.stdlib_module_names}))


def _constant(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _is_name(node: ast.AST, name: str) -> bool:
    return isinstance(node, ast.Name) and node.id == name


def _only_reads(command: list[ast.expr]) -> bool:
    """Whether these words after ``git`` read a repository without starting another program."""
    if not command:
        return False
    if _constant(command[0]) == "cat-file":
        # Its options can run a filter. With one more word after the type there is no room for them.
        return len(command) == 3 and _constant(command[1]) == "blob" and not isinstance(command[2], ast.Starred)
    # ``--help`` opens a viewer that the settings of Git can name, but only as the first word.
    if len(command) > 1 and _constant(command[1]) in {None, "--help"}:
        return False
    return _constant(command[0]) in _GIT_READS


def _imports_late(nodes: list[ast.AST], tree: ast.Module) -> bool:
    """Whether a file that can place another file imports anything after its first lines."""
    early = 0
    for item in tree.body[ast.get_docstring(tree, clean=False) is not None :]:
        if not isinstance(item, (ast.Import, ast.ImportFrom)):
            break
        early += 1
    places = any(isinstance(node, ast.Attribute) and node.attr in _PLACES_A_FILE for node in nodes)
    return places and sum(isinstance(node, (ast.Import, ast.ImportFrom)) for node in nodes) > early


class _Tool:
    """One pass over a file, so that no launch has to read the whole tree again."""

    def __init__(self, tree: ast.Module) -> None:
        self.nodes = list(ast.walk(tree))
        self.names = Counter(node.id for node in self.nodes if isinstance(node, ast.Name))
        self.defined = Counter(node.name for node in self.nodes if isinstance(node, _SCOPES[:3]))
        self.called = {id(node.func) for node in self.nodes if isinstance(node, ast.Call)}
        self.owners = {id(node.value) for node in self.nodes if isinstance(node, ast.Attribute)}
        self.calls: defaultdict[str, list[ast.Call]] = defaultdict(list)
        for node in self.nodes:
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.calls[node.func.id].append(node)
        self.wrappers: dict[int, tuple[ast.FunctionDef, Counter[str]]] = {}
        self.parsed: set[int] = set()
        for item in tree.body:
            if isinstance(item, ast.FunctionDef):
                self._read_function(item)

    def _read_function(self, function: ast.FunctionDef) -> None:
        inside = list(ast.walk(function))
        if any(isinstance(node, (*_SCOPES, ast.Global)) and node is not function for node in inside):
            return
        names = Counter(node.id for node in inside if isinstance(node, ast.Name))
        for node in inside:
            if isinstance(node, ast.Call):
                self.wrappers[id(node)] = (function, names)
        self._read_parsed_arguments(inside)

    def _read_parsed_arguments(self, inside: list[ast.AST]) -> None:
        """Note ``args.name`` where ``args`` can only be what ``parser.parse_args()`` returned."""
        parsed = Counter(
            node.targets[0].id
            for node in inside
            if isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Attribute)
            and node.value.func.attr == "parse_args"
            and not node.value.args
            and not node.value.keywords
        )
        bound = Counter(node.id for node in inside if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load))
        bound.update(node.arg for node in inside if isinstance(node, ast.arg))
        bound.update(node.name for node in inside if isinstance(node, ast.ExceptHandler) and node.name)
        bound.update(
            (item.asname or item.name).split(".")[0]
            for node in inside
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for item in node.names
        )
        self.parsed.update(
            id(node)
            for node in inside
            if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and parsed[node.value.id]
            and parsed[node.value.id] == bound[node.value.id]
        )

    def reads_with_git(self, launch: ast.Call) -> bool:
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
            return _only_reads(rest)
        return len(rest) == 1 and self._wrapper_reads(launch, rest[0].value)

    def _wrapper_reads(self, launch: ast.Call, forwarded: ast.expr) -> bool:
        """Check that every caller of the wrapper around ``launch`` names a Git command that only reads."""
        if id(launch) not in self.wrappers:
            return False
        wrapper, inside = self.wrappers[id(launch)]
        if wrapper.decorator_list or wrapper.args.vararg is None:
            return False
        rest = wrapper.args.vararg.arg
        if not _is_name(forwarded, rest) or inside[rest] != 1 or self.defined[wrapper.name] != 1:
            return False
        position = len(wrapper.args.posonlyargs) + len(wrapper.args.args)
        calls = self.calls[wrapper.name]
        # Any other use of the name could call the wrapper with something else.
        return self.names[wrapper.name] == len(calls) and all(
            len(call.args) > position
            and not any(isinstance(item, ast.Starred) for item in call.args[:position])
            and _only_reads(call.args[position:])
            for call in calls
        )

    def _plain_name(self, node: ast.Name) -> bool:
        if node.id in _GUARDED_MODULES:
            return id(node) in self.owners
        return node.id in _BUILTINS or not (node.id in _OTHER_NAMES or node.id.startswith("__"))

    def _plain_member(self, node: ast.Attribute) -> bool:
        if not isinstance(node.ctx, ast.Load):
            return False
        if _is_name(node.value, "subprocess"):
            return node.attr in _SUBPROCESS_VALUES or (node.attr in _LAUNCHES and id(node) in self.called)
        return node.attr in _MEMBERS or (id(node) in self.parsed and not node.attr.startswith("_"))

    def plain(self, node: ast.AST) -> bool:
        """Whether this part of the file is one of the few that are known to be harmless."""
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            return _plain_import(node)
        if isinstance(node, ast.Name):
            return self._plain_name(node)
        if isinstance(node, ast.Attribute):
            return self._plain_member(node)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            return not _is_name(node.func.value, "subprocess") or self.reads_with_git(node)
        # A class can define members of its own, and a pattern reads members without naming them.
        return not isinstance(node, (ast.ClassDef, ast.Match))


def _plain_import(node: ast.Import | ast.ImportFrom) -> bool:
    if isinstance(node, ast.Import):
        return all(item.name in _IMPORTS and not (item.name in _GUARDED_MODULES and item.asname) for item in node.names)
    allowed = _IMPORTED_NAMES.get(node.module or "", set())
    return not node.level and all(item.name in allowed for item in node.names)


@lru_cache(maxsize=128)
def separate_python(relative: Path, data: bytes) -> bool:
    """Accept a tool that cannot load another file of its package or start one.

    It may use a few standard modules and plain members, and read a repository with
    Git. Anything else, including a file that cannot be read reliably, is not accepted.
    This judges the package as it was read. What a tool copies into it later is new
    content, and only a new scan can judge that.
    """
    if len(data) > _MAX_BYTES or shares_a_standard_name(relative):
        return False
    try:
        source = data.decode()
        if has_source_encoding(source):
            return False
        tree = ast.parse(source)
        tool = _Tool(tree)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return not _imports_late(tool.nodes, tree) and all(tool.plain(node) for node in tool.nodes)
