"""Report credential-shaped Python environment reads without disclosing names or values."""

from __future__ import annotations

import ast
from pathlib import Path

from ..models import Finding, Severity
from .security_shell_reads import _credential_name


def _environment(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "environ"
        and isinstance(node.value, ast.Name)
        and node.value.id == "os"
    )


def _key(node: ast.AST) -> ast.expr | None:
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load) and _environment(node.value):
        return node.slice
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
        owner = node.func.value
        if node.func.attr == "getenv" and isinstance(owner, ast.Name) and owner.id == "os":
            return node.args[0]
        if node.func.attr == "get" and _environment(owner):
            return node.args[0]
    return None


def python_credential_reads(path: Path, content: str) -> list[Finding]:
    if path.suffix != ".py" or len(content) > 128 * 1024 or ("getenv" not in content and "environ" not in content):
        return []
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        return []
    if not any(
        isinstance(stmt, ast.Import) and any(a.name == "os" and not a.asname for a in stmt.names) for stmt in tree.body
    ):
        return []
    locations = set()
    for node in ast.walk(tree):
        key = _key(node)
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
