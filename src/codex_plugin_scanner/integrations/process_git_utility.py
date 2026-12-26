"""Check the surrounding bindings of a Git helper in a standalone Python file utility."""

from __future__ import annotations

import ast
from collections import Counter
from dataclasses import replace

from ..models import Finding, FindingReviewGap

_GIT_REVIEW_GUIDANCE = {
    FindingReviewGap.GIT_CALLERS: (
        "Check who supplies Git arguments",
        "The scanner could not verify every caller that can supply additional arguments.",
        "Trace calls and imports of this helper across the package. Limit the Git subcommands and options it accepts.",
    ),
    FindingReviewGap.GIT_BINDINGS: (
        "Check bindings around the Git launch",
        "The scanner could not verify the surrounding Python bindings.",
        "Review imports, assignments and calls that can change the launch or its arguments.",
    ),
    FindingReviewGap.GIT_ENVIRONMENT: (
        "Check the Git child environment",
        "The scanner could not verify the environment passed to this Git process.",
        "Trace the values supplied to env, including executable lookup and Git configuration variables.",
    ),
}


def git_review_lines(calls: list[ast.Call], nodes: list[ast.AST]) -> set[int]:
    """Keep annotations off lines shared with another candidate or raw string match."""
    checked_nodes = {node for call in calls for node in ast.walk(call)}
    literal_ranges = [
        (node.lineno, node.end_lineno or node.lineno)
        for node in nodes
        if isinstance(node, ast.Constant)
        and isinstance(node.value, (str, bytes))
        and (node not in checked_nodes or node.lineno != node.end_lineno)
    ]
    counts = Counter(call.lineno for call in calls)
    return {line for line, count in counts.items() if count == 1 and not any(a <= line <= b for a, b in literal_ranges)}


def annotate_git_review_gap(finding: Finding, gap: FindingReviewGap) -> Finding:
    title, explanation, remediation = _GIT_REVIEW_GUIDANCE[gap]
    return replace(
        finding,
        title=title,
        description="This Git launch pattern uses a list of arguments and does not request a shell. "
        f"{explanation} Review the launch for possible argument injection.",
        remediation=remediation,
        review_gap=gap,
    )


_MODULES = {
    "os",
    "sys",
    "subprocess",
    "stat",
    "fcntl",
    "shutil",
    "secrets",
    "hashlib",
    "json",
    "re",
}
_FROM = {"datetime": {"datetime", "timezone"}, "urllib.parse": {"urlsplit", "parse_qs"}}
_BUILTINS = {
    "ValueError",
    "all",
    "any",
    "bool",
    "hasattr",
    "int",
    "isinstance",
    "iter",
    "len",
    "list",
    "map",
    "next",
    "print",
    "str",
}
_METHODS = {
    "S_IMODE",
    "S_ISDIR",
    "S_ISREG",
    "abspath",
    "add",
    "append",
    "basename",
    "close",
    "commonpath",
    "compile",
    "decode",
    "dirname",
    "dumps",
    "encode",
    "endswith",
    "exit",
    "fchmod",
    "fdopen",
    "fileno",
    "flock",
    "flush",
    "fstat",
    "fsync",
    "fullmatch",
    "get",
    "getuid",
    "group",
    "groups",
    "hexdigest",
    "isabs",
    "isoformat",
    "join",
    "lexists",
    "link",
    "loads",
    "lstat",
    "lstrip",
    "mkdir",
    "now",
    "open",
    "read",
    "realpath",
    "relpath",
    "replace",
    "rstrip",
    "sha256",
    "split",
    "splitlines",
    "startswith",
    "stat",
    "strftime",
    "strip",
    "token_hex",
    "unlink",
    "update",
    "values",
    "which",
    "write",
}
_OS = {
    "name",
    "path",
    "environ",
    "close",
    "fchmod",
    "fdopen",
    "fstat",
    "fsync",
    "getuid",
    "link",
    "lstat",
    "mkdir",
    "open",
    "replace",
    "stat",
    "unlink",
}


def _local_helper(tree: ast.Module, call: ast.Call, filters: set[ast.DictComp]) -> bool:
    # Only the checked environment and launch can precede the return-code check.
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef) or len(fn.body) != 4:
            continue
        env, launch, check, result = fn.body
        if not (
            isinstance(env, ast.Assign)
            and env.value in filters
            and isinstance(launch, ast.Assign)
            and launch.value is call
            and len(launch.targets) == 1
            and isinstance(launch.targets[0], ast.Name)
            and isinstance(check, ast.If)
            and not check.orelse
            and len(check.body) == 1
            and isinstance(check.body[0], ast.Raise)
            and isinstance(result, ast.Return)
            and isinstance(result.value, ast.Name)
            and result.value.id == launch.targets[0].id
        ):
            continue
        if len(fn.args.args) != 3 or len(fn.args.defaults) != 1:
            return False
        return ast.unparse(check.test) == f"{result.value.id}.returncode not in {fn.args.args[2].arg}"
    return False


def git_utility_scope(
    tree: ast.Module,
    nodes: list[ast.AST],
    calls: list[ast.Call],
    filters: set[ast.DictComp],
    edits: dict[ast.expr, str],
) -> bool:
    """Require one checked wrapper. The caller also verifies all argv and env references."""
    if len(calls) != 1 or len(filters) != 1 or not _local_helper(tree, calls[0], filters):
        return False
    if not any(k.arg == "env" for k in calls[0].keywords):
        return False
    parents = {child: node for node in nodes for child in ast.iter_child_nodes(node)}
    top_level = set(tree.body)
    functions = {n.name for n in top_level if isinstance(n, ast.FunctionDef)}
    if len(functions) != sum(isinstance(n, ast.FunctionDef) for n in top_level):
        return False
    if not any(isinstance(n, ast.Import) and any(a.name == "os" for a in n.names) for n in top_level):
        return False
    imported = {a.name for n in tree.body if isinstance(n, ast.ImportFrom) for a in n.names}
    reserved = _MODULES | _BUILTINS | imported
    callable_names = functions | _BUILTINS | (imported & {"urlsplit", "parse_qs"})
    protected = reserved | functions
    if functions & reserved:
        return False
    for n in nodes:
        if isinstance(
            n,
            (
                ast.Global,
                ast.Nonlocal,
                ast.ClassDef,
                ast.AsyncFunctionDef,
                ast.Lambda,
                ast.NamedExpr,
                ast.Match,
                ast.Delete,
                ast.AnnAssign,
            ),
        ):
            return False
        if isinstance(n, ast.Import) and (
            n not in top_level or any(a.asname or a.name not in _MODULES for a in n.names)
        ):
            return False
        if isinstance(n, ast.ImportFrom) and (
            n not in top_level
            or n.level
            or any(a.asname or a.name not in _FROM.get(n.module or "", set()) for a in n.names)
        ):
            return False
        if isinstance(n, ast.FunctionDef) and (
            n not in top_level
            or n.decorator_list
            or n.returns
            or any(
                not isinstance(item, (ast.Constant, ast.Tuple, ast.Load))
                for default in [*n.args.defaults, *n.args.kw_defaults]
                if default
                for item in ast.walk(default)
            )
        ):
            return False
        if isinstance(n, ast.arg) and (n.annotation or n.arg in protected):
            return False
        if isinstance(n, ast.ExceptHandler) and n.name in protected:
            return False
        if isinstance(n, ast.Name):
            if n.id.startswith("__") and n.id != "__name__":
                return False
            if not isinstance(n.ctx, ast.Load) and n.id in protected:
                return False
            if n.id in _MODULES:
                parent = parents[n]
                if isinstance(parent, ast.Call) and ast.unparse(parent) == "hasattr(os, name)":
                    continue
                if not isinstance(parent, ast.Attribute):
                    return False
                if n.id == "sys" and parent.attr not in {"argv", "exit", "stdin", "stderr"}:
                    return False
                if n.id == "os" and parent.attr not in _OS and not parent.attr.startswith("O_"):
                    return False
                if (
                    n.id == "os"
                    and parent.attr == "environ"
                    and parents[parent] not in edits
                    and not any(parent in ast.walk(f) for f in filters)
                ):
                    return False
        if isinstance(n, ast.Attribute) and (n.attr.startswith("_") or not isinstance(n.ctx, ast.Load)):
            return False
        if isinstance(n, ast.Call) and n is not calls[0]:
            if isinstance(n.func, ast.Name) and n.func.id in callable_names:
                continue
            if not isinstance(n.func, ast.Attribute) or n.func.attr not in _METHODS:
                return False
    return True
