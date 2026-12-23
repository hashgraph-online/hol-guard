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
    # Visit defaults and decorators immediately. Function bodies look up globals
    # when called, so resolve them after the enclosing scope has been visited.
    pending: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda, dict[str, str]]] = []
    stack: list[tuple[ast.AST, dict[str, str]]] = [(tree, {})]
    while stack or pending:
        if not stack:
            fn, outer = pending.pop()
            local = outer.copy()
            args = fn.args
            for param in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
                if param:
                    local.pop(param.arg, None)
            body = [fn.body] if isinstance(fn, ast.Lambda) else fn.body
            stack.extend((child, local) for child in reversed(body))
        node, imports = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pending.append((node, imports))
            if not isinstance(node, ast.Lambda):
                imports.pop(node.name, None)
                stack.extend((expr, imports) for expr in node.decorator_list)
            stack.append((node.args, imports))
            continue
        if isinstance(node, ast.ClassDef):
            imports.pop(node.name, None)
            imports = imports.copy()
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            imports.pop(node.id, None)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            imports.pop(node.name, None)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                if alias.name == "os":
                    imports[name] = "os"
                else:
                    imports.pop(name, None)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                name = alias.asname or alias.name
                if not node.level and node.module == "os" and alias.name in {"getenv", "environ"}:
                    imports[name] = alias.name
                else:
                    imports.pop(name, None)
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            stack.extend((target, imports) for target in targets)
            stack.append((node.value, imports))
            continue
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            imports = imports.copy()
            stack.extend(
                (child, imports) for child in ast.iter_child_nodes(node) if not isinstance(child, ast.comprehension)
            )
            stack.extend((gen, imports) for gen in reversed(node.generators))
            continue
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
