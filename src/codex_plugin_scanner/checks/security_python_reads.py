"""Report credential-shaped Python environment reads without disclosing names or values."""

from __future__ import annotations

import ast
from pathlib import Path

from ..models import Finding, Severity
from .security_shell_reads import _credential_name


def _matches(node: ast.expr, member: str, imports: dict[str, str]) -> bool:
    if isinstance(node, ast.Name):
        return imports.get(node.id) == member
    return (
        isinstance(node, ast.Attribute)
        and node.attr == member
        and isinstance(node.value, ast.Name)
        and imports.get(node.value.id) == "os"
    )


def _key(node: ast.AST, imports: dict[str, str]) -> ast.expr | None:
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load) and _matches(node.value, "environ", imports):
        return node.slice
    if isinstance(node, ast.Call):
        func = node.func
        if _matches(func, "getenv", imports) or (
            isinstance(func, ast.Attribute) and func.attr == "get" and _matches(func.value, "environ", imports)
        ):
            return node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "key"), None)
    return None


def python_credential_reads(path: Path, content: str) -> list[Finding]:
    if path.suffix != ".py" or len(content) > 128 * 1024 or ("getenv" not in content and "environ" not in content):
        return []
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        return []
    locations: set[int] = set()
    stack: list[tuple[ast.AST, dict[str, str]]] = [(tree, {})]
    while stack:
        node, imports = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            imports = imports.copy()
            if not isinstance(node, ast.ClassDef):
                args = node.args
                for param in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
                    if param:
                        imports.pop(param.arg, None)
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports[alias.asname or alias.name] = "os" if alias.name == "os" else ""
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                imports[alias.asname or alias.name] = (
                    alias.name if not node.level and node.module == "os" and alias.name in {"getenv", "environ"} else ""
                )
        stack.extend((child, imports) for child in reversed(list(ast.iter_child_nodes(node))))
        key = _key(node, imports)
        if isinstance(key, ast.Constant) and isinstance(key.value, str) and _credential_name(key.value):
            locations.add(key.lineno)
    return [
        Finding(
            rule_id="RUNTIME_CREDENTIAL_ACCESS",
            severity=Severity.LOW,
            category="security",
            title="Runtime credential access",
            description="Python reads an environment variable named like a credential. Its value is unknown.",
            remediation="Check where the value goes. Keep credentials out of exports, logs and responses.",
            file_path=path.as_posix(),
            line_number=line,
        )
        for line in sorted(locations)
    ]
