"""Tell a library method named `eval` apart from Python's own `eval`. Never execute a scanned file."""

from __future__ import annotations

import ast
import re
import sys
from collections import Counter
from dataclasses import replace
from itertools import islice
from pathlib import Path

from ..models import Finding, Severity
from ..path_support import read_text_file_within_root
from .mcp_stdio import has_source_encoding

METHOD_EVAL_RULE = "COMMAND_INJECTION_EVAL"
# Names that run Python code or reach the module that does.
_CODE_NAMES = frozenset({"eval", "exec", "compile", "__import__", "builtins", "__builtins__", "f_builtins"})
_BUILTIN_MODULES = frozenset({"builtins", "__builtins__", "f_builtins"})
# Libraries whose `eval` method runs Python or Python-like expressions.
_PYTHON_EVALUATORS = frozenset(
    ["IPython", "asteval", "cudf", "dask", "geopandas", "modin", "numexpr", "pandas", "rpyc", "simpleeval", "vaex"]
)
_LIMIT = 128 * 1024
_MAX_FILES = 32
_MAX_PROJECT_FILES = 1000
_MAX_PROJECT_SIZE = 8 * 1024 * 1024
_MAX_DEPTH = 16
_EVAL_TEXT = re.compile(r"\beval\s*\(")
_CODE_TEXT = re.compile(r"(?<!\.)\b(?:exec|compile|__import__)\s*\(")
_EVALUATOR_TEXT = re.compile(rf"\b(?:{'|'.join(sorted(_PYTHON_EVALUATORS))})\b")
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def _reaches_python_code(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        # Storing a value under one of these names, such as a field called `compile`, runs nothing.
        return isinstance(node.ctx, ast.Load) and node.id in _CODE_NAMES
    if isinstance(node, ast.Attribute):
        return node.attr in _BUILTIN_MODULES or node.attr == "__import__"
    if isinstance(node, ast.Subscript):
        return isinstance(node.slice, ast.Constant) and node.slice.value in _CODE_NAMES
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and node.value in _BUILTIN_MODULES
    if isinstance(node, ast.Import):
        modules = [alias.name for alias in node.names]
    elif isinstance(node, ast.ImportFrom):
        modules = [node.module or "", *(alias.name for alias in node.names)]
    else:
        return False
    return any(module.partition(".")[0] in _BUILTIN_MODULES for module in modules)


def _is_library(module: str) -> bool:
    # The standard library holds the lookups that can return any module, such as `sys.modules`.
    return module.partition(".")[0] not in sys.stdlib_module_names


class _Libraries:
    """Trace a value back to the libraries a file imports.

    A name counts only when every binding in its scope comes from an imported library. Parameters,
    loop targets, instance attributes and anything else that is unclear do not count.
    """

    def __init__(self, tree: ast.Module) -> None:
        self.scopes: dict[ast.AST, ast.AST] = {}
        self._parents: dict[ast.AST, ast.AST] = {}
        self._bindings: dict[tuple[ast.AST, str], list[ast.expr | bool]] = {}
        self._known: dict[tuple[ast.AST, str], bool] = {}
        self._unclear: set[str] = set()
        self._stored_attributes: set[str] = set()
        self._star_import = False
        values: dict[ast.AST, ast.expr | bool] = {}
        pending: list[tuple[ast.AST, ast.AST]] = [(tree, tree)]
        while pending:
            node, scope = pending.pop()
            self.scopes[node] = scope
            self._bind(node, scope, values)
            inner = scope
            if isinstance(node, _FUNCTIONS):
                self._parents[node] = scope
                inner = node
            pending.extend((child, inner) for child in ast.iter_child_nodes(node))

    def _add(self, scope: ast.AST, name: str, value: ast.expr | bool) -> None:
        self._bindings.setdefault((scope, name), []).append(value)

    def _bind(self, node: ast.AST, scope: ast.AST, values: dict[ast.AST, ast.expr | bool]) -> None:
        # A parent is visited before its children, so `values` already holds the value of a simple target.
        if isinstance(node, ast.Assign):
            values.update((target, node.value) for target in node.targets)
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            values[node.target] = node.value or True
        elif isinstance(node, ast.withitem) and node.optional_vars:
            values[node.optional_vars] = node.context_expr
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            self._add(scope, node.id, values.get(node, False))
        elif isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load):
            self._stored_attributes.add(node.attr)
        elif isinstance(node, ast.arg):
            self._add(scope, node.arg, False)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            self._add(scope, node.name, False)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            self._unclear.update(node.names)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            self._add(scope, node.name, False)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            self._add(scope, node.rest, False)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                self._add(scope, alias.asname or alias.name.partition(".")[0], _is_library(alias.name))
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                self._star_import |= alias.name == "*"
                self._add(scope, alias.asname or alias.name, bool(node.level) or _is_library(node.module or ""))

    def _knows_name(self, name: str, scope: ast.AST, depth: int) -> bool:
        if name in self._unclear or self._star_import:
            return False
        key = (scope, name)
        while key not in self._bindings:
            if key[0] not in self._parents:
                return False
            key = (self._parents[key[0]], name)
        if key not in self._known:
            self._known[key] = False  # A value that depends on itself is unclear.
            self._known[key] = all(
                value if isinstance(value, bool) else self.knows(value, key[0], depth + 1)
                for value in self._bindings[key]
            )
        return self._known[key]

    def _is_builtin(self, name: str) -> bool:
        return all(bound != name for _, bound in self._bindings)

    def knows(self, node: ast.expr, scope: ast.AST, depth: int = 0) -> bool:
        """Return whether a value can only come from a library this file imports."""
        if depth > _MAX_DEPTH:
            return False
        if isinstance(node, ast.Constant):
            return node.value is None
        if isinstance(node, ast.Name):
            return self._knows_name(node.id, scope, depth)
        if isinstance(node, ast.Attribute):
            private = node.attr.startswith("__") or node.attr in self._stored_attributes
            return not private and self.knows(node.value, scope, depth + 1)
        if isinstance(node, ast.IfExp):
            return self.knows(node.body, scope, depth + 1) and self.knows(node.orelse, scope, depth + 1)
        if isinstance(node, ast.BoolOp):
            return all(self.knows(value, scope, depth + 1) for value in node.values)
        if isinstance(node, (ast.Await, ast.NamedExpr)):
            return self.knows(node.value, scope, depth + 1)
        if not isinstance(node, ast.Call):
            return False
        name = node.args[0].value if len(node.args) == 1 and isinstance(node.args[0], ast.Constant) else None
        if ast.unparse(node.func) == "importlib.import_module" and isinstance(name, str) and not node.keywords:
            return _is_library(name)
        if isinstance(node.func, ast.Name) and node.func.id == "getattr" and self._is_builtin("getattr"):
            literal = len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and str(node.args[1].value)
            return (
                bool(literal)
                and not str(literal).startswith("__")
                and all(self.knows(value, scope, depth + 1) for value in (node.args[0], *node.args[2:]))
            )
        return self.knows(node.func, scope, depth + 1)


def _names_a_member_eval(node: ast.AST) -> bool:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name == "eval"
    if isinstance(node, ast.Attribute):
        return node.attr == "eval" and not isinstance(node.ctx, ast.Load)
    return isinstance(node, ast.Name) and node.id == "eval" and not isinstance(node.ctx, ast.Load)


def _plugin_severities(root: Path) -> frozenset[Severity]:
    """Return the lowered severities a plugin supports, reading every Python file it contains.

    An object may come from another module, so code execution anywhere rules out both severities. A
    Python expression library rules out only calls that pass it an expression.
    """
    supported = {Severity.INFO, Severity.MEDIUM}
    remaining = _MAX_PROJECT_SIZE
    try:
        paths = list(islice(root.rglob("*.py"), _MAX_PROJECT_FILES + 1))
        if len(paths) > _MAX_PROJECT_FILES:
            return frozenset()
        for path in paths:
            content = read_text_file_within_root(root, path, max_bytes=_LIMIT)
            remaining -= len(content)
            if remaining < 0 or has_source_encoding(content) or _CODE_TEXT.search(content):
                return frozenset()
            if any(_reaches_python_code(node) or _names_a_member_eval(node) for node in ast.walk(ast.parse(content))):
                return frozenset()
            if _EVALUATOR_TEXT.search(content):
                supported.discard(Severity.MEDIUM)
    except (OSError, SyntaxError, ValueError, RecursionError, OverflowError):
        return frozenset()
    return frozenset(supported)


def method_eval_lines(content: str) -> dict[int, Severity]:
    """Map each line whose only `eval` is a method call to the severity its source supports.

    The analyzer may report one match for a whole file, so any other code execution in the file,
    including text inside a string, leaves every match at its original severity.
    """
    if has_source_encoding(content) or _CODE_TEXT.search(content):
        return {}
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        return {}
    nodes = list(ast.walk(tree))
    if any(_reaches_python_code(node) for node in nodes):
        return {}
    calls = [
        (n, n.func)
        for n in nodes
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "eval"
    ]
    text_lines = re.split(r"\r\n|\r|\n", content)
    matches = Counter({number: len(_EVAL_TEXT.findall(line)) for number, line in enumerate(text_lines, 1)})
    if +matches != Counter(method.end_lineno for _, method in calls):
        return {}
    lines: dict[int, Severity] = {}
    libraries: _Libraries | None = None
    for call, method in calls:
        line = method.end_lineno
        if line is None:
            return {}
        if call.args or call.keywords:
            libraries = libraries or _Libraries(tree)
            if not libraries.knows(method.value, libraries.scopes[call]):
                return {}
            lines[line] = Severity.MEDIUM
        else:
            _ = lines.setdefault(line, Severity.INFO)
    return lines


def review_method_evals(root: Path, findings: list[Finding]) -> list[Finding]:
    """Lower critical `eval` matches that the source shows to be calls to a library method."""
    cache: dict[str, dict[int, Severity]] = {}
    supported: frozenset[Severity] | None = None
    output: list[Finding] = []
    for item in findings:
        path = item.file_path
        if (
            path
            and item.line_number
            and item.rule_id == METHOD_EVAL_RULE
            and item.severity == Severity.CRITICAL
            and Path(path).suffix == ".py"
        ):
            if path not in cache and len(cache) < _MAX_FILES:
                try:
                    cache[path] = method_eval_lines(read_text_file_within_root(root, root / path, max_bytes=_LIMIT))
                except (OSError, ValueError):
                    cache[path] = {}
            lines = cache.get(path, {})
            if lines:
                if supported is None:
                    supported = _plugin_severities(root)
                # The analyzer may report one match for a whole file, so every match must qualify.
                if not supported.issuperset(lines.values()):
                    lines = {}
            severity = lines.get(item.line_number)
            if severity == Severity.INFO:
                item = replace(
                    item,
                    severity=severity,
                    title="Method named eval",
                    description="This line calls a method named eval without arguments. It does not run Python's eval.",
                    remediation="No change is needed unless the method itself runs code.",
                )
            elif severity is not None:
                item = replace(
                    item,
                    severity=severity,
                    title="Review a library's eval method",
                    description="This line passes an expression to a library method named eval. "
                    "No call to Python's own eval was found in this file.",
                    remediation="Check which language the library evaluates and where the expression comes from.",
                )
        output.append(item)
    return output
