"""Tell a library method named `eval` apart from Python's own `eval`. Never execute a scanned file."""

from __future__ import annotations

import ast
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import replace
from pathlib import Path

from ..models import Finding, Severity
from ..path_support import read_text_file_within_root
from .mcp_stdio import has_source_encoding

METHOD_EVAL_RULE = "COMMAND_INJECTION_EVAL"
# Names that run Python code or reach the module that does.
_CODE_NAMES = frozenset({"eval", "exec", "compile", "__import__", "builtins", "__builtins__"})
_BUILTIN_MODULES = frozenset({"builtins", "__builtins__"})
# Lookups that can return any module or attribute, including `builtins`.
_LOOKUP_NAMES = frozenset(
    {
        "__dict__",
        "__globals__",
        "__loader__",
        "globals",
        "locals",
        "modules",
        "vars",
        "module_from_spec",
        "__subclasses__",
    }
)
_NAMED_LOOKUPS = {
    "__getattribute__": 0,
    "attrgetter": 0,
    "getattr": 1,
    "import_module": 0,
    "load_module": 0,
    "resolve_name": 0,
}
# Libraries whose `eval` method runs Python-like expressions.
_PYTHON_EVALUATORS = frozenset({"asteval", "numexpr", "pandas", "simpleeval"})
_LIMIT = 128 * 1024
_MAX_FILES = 32
_EVAL_TEXT = re.compile(r"\beval\s*\(")
_CODE_TEXT = re.compile(r"(?<!\.)\b(?:exec|compile|__import__)\s*\(")


def _reaches_python_code(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        # Storing a value under one of these names, such as a field called `compile`, runs nothing.
        return isinstance(node.ctx, ast.Load) and node.id in _CODE_NAMES
    if isinstance(node, ast.Attribute):
        return node.attr in _BUILTIN_MODULES or node.attr == "__import__"
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and node.value in _BUILTIN_MODULES | _PYTHON_EVALUATORS
    if isinstance(node, ast.Import):
        modules = [alias.name for alias in node.names]
    elif isinstance(node, ast.ImportFrom):
        if any(alias.asname and alias.name in _LOOKUP_NAMES | _NAMED_LOOKUPS.keys() for alias in node.names):
            return True
        modules = [node.module or "", *(alias.name for alias in node.names)]
    else:
        return False
    return any(module.partition(".")[0] in _BUILTIN_MODULES | _PYTHON_EVALUATORS for module in modules)


def _identifier(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.arg if isinstance(node, ast.arg) else None


def _is_computed_lookup(node: ast.AST) -> bool:
    if isinstance(node, (ast.Name, ast.Attribute)):
        return _identifier(node) in _LOOKUP_NAMES
    if not isinstance(node, ast.Call):
        return False
    position = _NAMED_LOOKUPS.get(_identifier(node.func) or "")
    if position is None:
        return False
    # A literal name is checked with the other constants; anything else is unknown.
    return len(node.args) <= position or any(
        not (isinstance(argument, ast.Constant) and isinstance(argument.value, str))
        for argument in node.args[position : position + 1]
    )


def _stores_a_lookup(nodes: list[ast.AST]) -> bool:
    """Report a lookup function that is read without being called, such as `find = getattr`."""
    called = {id(node.func) for node in nodes if isinstance(node, ast.Call)}
    return any(
        isinstance(node, (ast.Name, ast.Attribute))
        and isinstance(node.ctx, ast.Load)
        and _identifier(node) in _NAMED_LOOKUPS
        and id(node) not in called
        for node in nodes
    )


def _bindings(node: ast.AST) -> tuple[Sequence[ast.AST], Sequence[ast.AST]]:
    """Return the targets a statement or expression fills and the values it fills them from."""
    if isinstance(node, ast.Assign):
        return node.targets, [node.value]
    if isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
        return [node.target], [node.value] if node.value else []
    if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
        return [node.target], [node.iter]
    if isinstance(node, ast.withitem):
        return [node.optional_vars] if node.optional_vars else [], [node.context_expr]
    if isinstance(node, ast.Match):
        return [case.pattern for case in node.cases], [node.subject]
    return [], []


def _names_from_lookups(nodes: list[ast.AST]) -> set[str]:
    """Collect every name in the file that may hold the result of a computed lookup.

    Names are matched across scopes, which can only keep a finding critical.
    """
    flows: list[tuple[set[str], Sequence[ast.AST]]] = []
    parameters: dict[str, set[str]] = {}
    for node in nodes:
        targets, values = _bindings(node)
        if targets:
            inner = _walk_all(targets)
            names = {name for part in inner if (name := _identifier(part))}
            names |= {part.name for part in inner if isinstance(part, (ast.MatchAs, ast.MatchStar)) and part.name}
            flows.append((names, values))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            arguments = {part.arg for part in ast.walk(node.args) if isinstance(part, ast.arg)}
            flows.append((arguments, [*node.args.defaults, *(d for d in node.args.kw_defaults if d)]))
            if isinstance(node, ast.Lambda):
                parameters.setdefault("", set()).update(arguments)
                continue
            parameters.setdefault(node.name, set()).update(arguments)
            results = [
                n.value for n in ast.walk(node) if isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)) and n.value
            ]
            flows.append(({node.name}, results))
        if isinstance(node, ast.ClassDef):
            # Creating the class passes its arguments to `__init__`.
            for part in node.body:
                if isinstance(part, ast.FunctionDef) and part.name == "__init__":
                    names = {argument.arg for argument in ast.walk(part.args) if isinstance(argument, ast.arg)}
                    parameters.setdefault(node.name, set()).update(names)
    for node in nodes:
        if isinstance(node, ast.Call):
            passed = [*node.args, *(keyword.value for keyword in node.keywords)]
            names = parameters.get(_identifier(node.func) or "", set())
            if isinstance(node.func, ast.Attribute):
                # A method such as `append` may keep its arguments in the object it belongs to.
                names = names | {name for part in ast.walk(node.func.value) if (name := _identifier(part))}
            if passed and names:
                flows.append((names, passed))
    # Follow each name once, so a long chain of assignments stays cheap.
    readers: dict[str, list[set[str]]] = {}
    pending: list[str] = []
    for names, values in flows:
        parts = _walk_all(values)
        if any(_is_computed_lookup(part) for part in parts):
            pending.extend(names)
        for name in {name for part in parts if (name := _identifier(part))}:
            readers.setdefault(name, []).append(names)
    found: set[str] = set()
    while pending:
        name = pending.pop()
        if name not in found:
            found.add(name)
            for names in readers.pop(name, []):
                pending.extend(names - found)
    return found


def _walk_all(values: Iterable[ast.AST]) -> list[ast.AST]:
    return [node for value in values for node in ast.walk(value)]


def method_eval_lines(content: str) -> dict[int, Severity]:
    """Map each line whose only `eval` is a method call to the severity its source supports.

    The analyzer may report one match for a whole file, so any other code execution in the file,
    including text inside a string, leaves every match at its original severity.
    """
    if has_source_encoding(content) or _CODE_TEXT.search(content):
        return {}
    try:
        nodes = list(ast.walk(ast.parse(content)))
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        return {}
    if any(_reaches_python_code(node) for node in nodes) or _stores_a_lookup(nodes):
        return {}
    calls = [
        (n.func, bool(n.args or n.keywords))
        for n in nodes
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "eval"
    ]
    text_lines = re.split(r"\r\n|\r|\n", content)
    matches = Counter({number: len(_EVAL_TEXT.findall(line)) for number, line in enumerate(text_lines, 1)})
    if +matches != Counter(method.end_lineno for method, _ in calls):
        return {}
    lookups = _names_from_lookups(nodes) if any(passes for _, passes in calls) else set[str]()
    if any(
        _is_computed_lookup(part) or _identifier(part) in lookups
        for method, passes in calls
        if passes
        for part in ast.walk(method.value)
    ):
        return {}
    lines: dict[int, Severity] = {}
    for method, passes in calls:
        line = method.end_lineno
        if line is None:
            return {}
        if passes:
            lines[line] = Severity.MEDIUM
        else:
            _ = lines.setdefault(line, Severity.INFO)
    return lines


def review_method_evals(root: Path, findings: list[Finding]) -> list[Finding]:
    """Lower critical `eval` matches that the source shows to be calls to a library method."""
    cache: dict[str, dict[int, Severity]] = {}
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
