"""Tell a library method named `eval` apart from Python's own `eval`. Never execute a scanned file."""

from __future__ import annotations

import ast
import re
from collections import Counter
from dataclasses import replace
from pathlib import Path

from ..models import Finding, Severity
from ..path_support import read_text_file_within_root
from .mcp_stdio import has_source_encoding

METHOD_EVAL_RULE = "COMMAND_INJECTION_EVAL"
# Names that run Python code or reach the module that does.
_CODE_NAMES = frozenset({"eval", "exec", "compile", "__import__", "builtins", "__builtins__"})
_BUILTIN_MODULES = frozenset({"builtins", "__builtins__"})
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
        return node.attr in _BUILTIN_MODULES
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and node.value in _BUILTIN_MODULES
    if isinstance(node, ast.Import):
        modules = [alias.name for alias in node.names]
    elif isinstance(node, ast.ImportFrom):
        modules = [node.module or "", *(alias.name for alias in node.names)]
    else:
        return False
    return any(module.partition(".")[0] in _BUILTIN_MODULES | _PYTHON_EVALUATORS for module in modules)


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
    if any(_reaches_python_code(node) for node in nodes):
        return {}
    calls = [
        n for n in nodes if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "eval"
    ]
    text_lines = re.split(r"\r\n|\r|\n", content)
    matches = Counter({number: len(_EVAL_TEXT.findall(line)) for number, line in enumerate(text_lines, 1)})
    if +matches != Counter(call.func.end_lineno for call in calls):
        return {}
    lines: dict[int, Severity] = {}
    for call in calls:
        line = call.func.end_lineno
        if line is None:
            return {}
        if call.args or call.keywords:
            lines[line] = Severity.MEDIUM
        else:
            lines.setdefault(line, Severity.INFO)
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
                    "The file does not call Python's eval.",
                    remediation="Check which language the library evaluates and where the expression comes from.",
                )
        output.append(item)
    return output
