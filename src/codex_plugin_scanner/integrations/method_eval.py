"""Tell a library method named `eval` apart from Python's own `eval`. Never execute a scanned file.

The rule under review matches the text `.eval(`. This review removes its false matches in ordinary
source code and keeps the critical severity whenever the source is unclear. It cannot prove that
deliberately hidden code is safe, and neither can a text rule: the same code under any other method
name has no match at all.
"""

from __future__ import annotations

import ast
import re
import sys
from collections import Counter
from dataclasses import dataclass, field, replace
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
# Names that turn the keys of a dictionary into attributes.
_ATTRIBUTE_MAKERS = frozenset(
    {"Namespace", "SimpleNamespace", "__dict__", "globals", "locals", "make_dataclass", "new_class", "setattr", "vars"}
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


def _text(node: ast.AST, depth: int = 0) -> str | None:
    """Return a string constant, joining the parts of `'built' + 'ins'`."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and depth < _MAX_DEPTH:
        left = _text(node.left, depth + 1)
        right = _text(node.right, depth + 1) if left is not None else None
        return left + right if left is not None and right is not None else None
    return None


def _reaches_python_code(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        # Storing a value under one of these names, such as a field called `compile`, runs nothing.
        return isinstance(node.ctx, ast.Load) and node.id in _CODE_NAMES
    if isinstance(node, ast.Attribute):
        return node.attr in _BUILTIN_MODULES or node.attr == "__import__"
    if isinstance(node, ast.Subscript):
        return _text(node.slice) in _CODE_NAMES
    if isinstance(node, (ast.Constant, ast.BinOp)):
        return _text(node) in _BUILTIN_MODULES
    if isinstance(node, ast.Import):
        modules = [alias.name for alias in node.names]
    elif isinstance(node, ast.ImportFrom):
        modules = [node.module or "", *(alias.name for alias in node.names)]
    else:
        return False
    return any(module.partition(".")[0] in _BUILTIN_MODULES for module in modules)


def _names_an_evaluator(node: ast.AST) -> bool:
    if isinstance(node, ast.Import):
        return any(alias.name.partition(".")[0] in _PYTHON_EVALUATORS for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        return (node.module or "").partition(".")[0] in _PYTHON_EVALUATORS
    return _text(node) in _PYTHON_EVALUATORS


def _libraries(module: str) -> frozenset[str] | None:
    root = module.partition(".")[0]
    # The standard library holds the lookups that can return any module, such as `sys.modules`.
    return None if root in sys.stdlib_module_names else frozenset({root})


class _Libraries:
    """Trace a value back to the libraries a file imports, or to None when its origin is unclear.

    A name counts only when every binding in its scope comes from an imported library. Parameters,
    loop targets, instance attributes and anything else that is unclear do not count. `trusted` holds
    the attribute and class names a result depends on, which no file of the plugin may redefine.
    """

    def __init__(self, tree: ast.Module) -> None:
        self.scopes: dict[ast.AST, ast.AST] = {}
        self._parents: dict[ast.AST, ast.AST] = {}
        self._bindings: dict[tuple[ast.AST, str], list[ast.expr | str | None]] = {}
        self._known: dict[tuple[ast.AST, str], frozenset[str] | None] = {}
        self._unclear: set[str] = set()
        self.trusted: set[str] = set()
        self._star_import = False
        values: dict[ast.AST, ast.expr | str | None] = {}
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

    def _add(self, scope: ast.AST, name: str, value: ast.expr | str | None) -> None:
        self._bindings.setdefault((scope, name), []).append(value)

    def _bind(self, node: ast.AST, scope: ast.AST, values: dict[ast.AST, ast.expr | str | None]) -> None:
        # A parent is visited before its children, so `values` already holds the value of a simple target.
        if isinstance(node, ast.Assign):
            values.update((target, node.value) for target in node.targets)
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            values[node.target] = node.value or ast.Constant(None)
        elif isinstance(node, ast.withitem) and node.optional_vars:
            values[node.optional_vars] = node.context_expr
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            self._add(scope, node.id, values.get(node))
        elif isinstance(node, ast.arg):
            self._add(scope, node.arg, None)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            self._add(scope, node.name, None)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            self._unclear.update(node.names)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            self._add(scope, node.name, None)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            self._add(scope, node.rest, None)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                self._add(scope, alias.asname or alias.name.partition(".")[0], alias.name)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                self._star_import |= alias.name == "*"
                self._add(scope, alias.asname or alias.name, "." if node.level else node.module)

    def _find(self, name: str, scope: ast.AST) -> tuple[ast.AST, str] | None:
        if name in self._unclear or self._star_import:
            return None
        while (scope, name) not in self._bindings:
            if scope not in self._parents:
                return None
            scope = self._parents[scope]
        return scope, name

    def _all(self, values: list[ast.expr], scope: ast.AST, depth: int) -> frozenset[str] | None:
        found: frozenset[str] = frozenset()
        for value in values:
            origin = self.trace(value, scope, depth + 1)
            if origin is None:
                return None
            found |= origin
        return found

    def _trace_name(self, name: str, scope: ast.AST, depth: int) -> frozenset[str] | None:
        key = self._find(name, scope)
        if key is None:
            return None
        if key not in self._known:
            self._known[key] = None  # A value that depends on itself is unclear.
            found: frozenset[str] = frozenset()
            for value in self._bindings[key]:
                if isinstance(value, ast.expr):
                    origin = self.trace(value, key[0], depth + 1)
                else:
                    origin = _libraries(value) if value is not None else None
                if origin is None:
                    return None
                found |= origin
            self._known[key] = found
        return self._known[key]

    def _trace_attribute(self, value: ast.expr, name: str, scope: ast.AST, depth: int) -> frozenset[str] | None:
        self.trusted.add(name)
        return None if name.startswith("__") else self.trace(value, scope, depth + 1)

    def _trace_import_module(self, node: ast.Call, scope: ast.AST) -> frozenset[str] | None:
        self.trusted.add("import_module")
        key = self._find("importlib", scope)
        module = _text(node.args[0]) if len(node.args) == 1 and not node.keywords else None
        if module is None or key is None or not isinstance(node.func, ast.Attribute):
            return None
        genuine = all(isinstance(v, str) and v.partition(".")[0] == "importlib" for v in self._bindings[key])
        named = isinstance(node.func.value, ast.Name) and node.func.value.id == "importlib"
        return _libraries(module) if genuine and named else None

    def _trace_call(self, node: ast.Call, scope: ast.AST, depth: int) -> frozenset[str] | None:
        function = node.func
        if isinstance(function, ast.Attribute) and function.attr == "import_module":
            return self._trace_import_module(node, scope)
        if isinstance(function, ast.Name) and function.id == "getattr":
            self.trusted.add("getattr")
            attribute = _text(node.args[1]) if len(node.args) > 1 else None
            if self._star_import or any(name == "getattr" for _, name in self._bindings):
                return None  # The file has its own `getattr`, which may return anything.
            if attribute is None or self._all(node.args[2:], scope, depth) is None:
                return None
            return self._trace_attribute(node.args[0], attribute, scope, depth)
        name = function.attr if isinstance(function, ast.Attribute) else getattr(function, "id", "")
        origin = self.trace(function, scope, depth + 1)
        if origin is None or name[:1].isupper():
            self.trusted.add(name)
            # The plugin does not define this class, so the instance belongs to a library even when a
            # module of the plugin supplied the library.
            return frozenset() if origin is not None and isinstance(function, ast.Attribute) else origin
        # A function may return its argument.
        passed = [*node.args, *(keyword.value for keyword in node.keywords)]
        extra = self._all([value for value in passed if not isinstance(value, ast.Constant)], scope, depth)
        return None if extra is None else origin | extra

    def trace(self, node: ast.expr, scope: ast.AST, depth: int = 0) -> frozenset[str] | None:
        """Return the libraries a value can come from, or None when that is unclear."""
        if depth > _MAX_DEPTH:
            return None
        if isinstance(node, ast.Constant):
            return frozenset() if node.value is None else None
        if isinstance(node, ast.Name):
            return self._trace_name(node.id, scope, depth)
        if isinstance(node, ast.Attribute):
            return self._trace_attribute(node.value, node.attr, scope, depth)
        if isinstance(node, ast.IfExp):
            return self._all([node.body, node.orelse], scope, depth)
        if isinstance(node, ast.BoolOp):
            return self._all(node.values, scope, depth)
        if isinstance(node, (ast.Await, ast.NamedExpr)):
            return self.trace(node.value, scope, depth + 1)
        return self._trace_call(node, scope, depth) if isinstance(node, ast.Call) else None


@dataclass
class _FileReview:
    """The severity each line supports, and what the plugin must not define for that to hold."""

    lines: dict[int, Severity] = field(default_factory=dict)
    names: set[str] = field(default_factory=set)
    modules: frozenset[str] = frozenset()


@dataclass
class _Plugin:
    names: set[str] = field(default_factory=set)
    modules: set[str] = field(default_factory=lambda: {""})
    evaluator: bool = False

    def supports(self, review: _FileReview) -> bool:
        # The analyzer may report one match for a whole file, so every match must qualify.
        if Severity.MEDIUM not in review.lines.values():
            return True
        return not (self.evaluator or "*" in self.names or review.names & self.names or review.modules & self.modules)


def _installs_eval(node: ast.Call, called: str) -> bool:
    """Return whether a call can give an object an `eval` attribute, as `Namespace(eval=run)` does."""
    return (called == "type" and len(node.args) == 3) or any(
        keyword.arg == "eval" and not isinstance(keyword.value, ast.Constant) for keyword in node.keywords
    )


def _has_eval_key(node: ast.AST) -> bool:
    return isinstance(node, ast.Dict) and any(_text(key) == "eval" for key in node.keys if key)


def _makes_attributes(node: ast.AST) -> bool:
    if isinstance(node, ast.ImportFrom):
        return any(alias.name in _ATTRIBUTE_MAKERS for alias in node.names)
    name = node.id if isinstance(node, ast.Name) else getattr(node, "attr", "")
    return name in _ATTRIBUTE_MAKERS


def _plain_type_uses(node: ast.AST) -> list[ast.AST]:
    """Return the children of a node where `setattr` or `type` is used without giving it another name."""
    if isinstance(node, ast.Call):
        name = node.func.id if isinstance(node.func, ast.Name) else ""
        return [node.func, *(node.args if name in {"isinstance", "issubclass"} else [])]
    return [node.left, *node.comparators] if isinstance(node, ast.Compare) else []


def _defined_names(node: ast.AST) -> list[str]:
    """Return the names a node defines, with `*` for a name that is not known before running."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return [node.name]
    if isinstance(node, ast.arg):
        return [node.arg]
    if isinstance(node, ast.Attribute):
        return [] if isinstance(node.ctx, ast.Load) else [node.attr]
    if isinstance(node, ast.Name):
        if isinstance(node.ctx, ast.Load):
            return ["*"] if node.id in {"setattr", "vars", "globals"} else []
        return [node.id]
    if isinstance(node, ast.Call):
        called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        if called in {"setattr", "__setattr__"}:
            name = _text(node.args[-2]) if len(node.args) > 1 else None
            return [name or "eval"]
        return ["eval"] if _installs_eval(node, called) else []
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        names: list[str] = []
        for alias in node.names:
            module = alias.name if isinstance(node, ast.Import) else node.module or ""
            # Another module can reach a standard library name through this one.
            standard = _libraries(module) is None and alias.name != "import_module"
            if standard or (alias.asname and alias.asname != alias.name):
                names.append(alias.asname or alias.name.partition(".")[0])
        return names
    return []


def _read_plugin(root: Path) -> _Plugin | None:
    """Collect what every Python file of a plugin defines.

    An object may come from another module, so the result is None when any file runs code, defines an
    `eval` method or cannot be read.
    """
    plugin = _Plugin()
    eval_key = makes_attributes = False
    remaining = _MAX_PROJECT_SIZE
    try:
        paths = list(islice(root.rglob("*.py"), _MAX_PROJECT_FILES + 1))
        if len(paths) > _MAX_PROJECT_FILES:
            return None
        for path in paths:
            plugin.modules.update(path.relative_to(root).with_suffix("").parts)
            content = read_text_file_within_root(root, path, max_bytes=_LIMIT)
            remaining -= len(content)
            if remaining < 0 or has_source_encoding(content) or _CODE_TEXT.search(content):
                return None
            iterated: set[ast.AST] = set()
            plain: set[ast.AST] = set()
            for node in ast.walk(ast.parse(content)):
                if _reaches_python_code(node):
                    return None
                plugin.evaluator |= _names_an_evaluator(node)
                eval_key |= _has_eval_key(node)
                # Looping over `vars(options)` changes nothing. A parent is visited before its children.
                if isinstance(node, (ast.For, ast.comprehension)) and isinstance(node.iter, ast.Call):
                    iterated.add(node.iter.func)
                plain.update(_plain_type_uses(node))
                if isinstance(node, ast.Name) and node.id in {"setattr", "type"} and node not in plain:
                    return None  # Under another name it could add an `eval` method unnoticed.
                if node not in iterated:
                    makes_attributes |= _makes_attributes(node)
                    plugin.names.update(_defined_names(node))
            plugin.evaluator |= bool(_EVALUATOR_TEXT.search(content))
    except (OSError, SyntaxError, ValueError, RecursionError, OverflowError):
        return None
    return None if "eval" in plugin.names or (eval_key and makes_attributes) else plugin


def _review_file(content: str) -> _FileReview:
    """Map each line whose only `eval` is a method call to the severity its source supports.

    The analyzer may report one match for a whole file, so any other code execution in the file,
    including text inside a string, leaves every match at its original severity.
    """
    if has_source_encoding(content) or _CODE_TEXT.search(content):
        return _FileReview()
    tree = ast.parse(content)
    nodes = list(ast.walk(tree))
    if any(_reaches_python_code(node) for node in nodes):
        return _FileReview()
    calls = [
        (n, n.func)
        for n in nodes
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "eval"
    ]
    text_lines = re.split(r"\r\n|\r|\n", content)
    matches = Counter({number: len(_EVAL_TEXT.findall(line)) for number, line in enumerate(text_lines, 1)})
    if +matches != Counter(method.end_lineno for _, method in calls):
        return _FileReview()
    review = _FileReview()
    libraries: _Libraries | None = None
    for call, method in calls:
        line = method.end_lineno
        if line is None:
            return _FileReview()
        if call.args or call.keywords:
            libraries = libraries or _Libraries(tree)
            origin = libraries.trace(method.value, libraries.scopes[call])
            if origin is None:
                return _FileReview()
            review.lines[line] = Severity.MEDIUM
            review.names = libraries.trusted
            review.modules |= origin
        else:
            _ = review.lines.setdefault(line, Severity.INFO)
    return review


def review_method_evals(root: Path, findings: list[Finding]) -> list[Finding]:
    """Lower critical `eval` matches that the source shows to be calls to a library method."""
    cache: dict[str, dict[int, Severity]] = {}
    plugin: _Plugin | None = None
    plugin_read = False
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
                cache[path] = {}
                try:
                    review = _review_file(read_text_file_within_root(root, root / path, max_bytes=_LIMIT))
                except (OSError, SyntaxError, ValueError, RecursionError, OverflowError):
                    review = _FileReview()
                if review.lines and not plugin_read:
                    plugin, plugin_read = _read_plugin(root), True
                if plugin is not None and plugin.supports(review):
                    cache[path] = review.lines
            severity = cache.get(path, {}).get(item.line_number)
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
