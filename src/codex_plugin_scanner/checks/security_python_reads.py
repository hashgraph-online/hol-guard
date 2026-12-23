"""Report credential-shaped Python environment reads without disclosing names or values."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

from ..models import Finding, Severity
from .security_shell_reads import _credential_name

_Imports = dict[str, frozenset[str]]


def _merge_bindings(target: _Imports, other: _Imports) -> None:
    for name, bindings in other.items():
        target[name] = target.get(name, frozenset()) | bindings


@dataclass
class _Join:
    body: _Imports
    alternative: _Imports


@dataclass
class _Bind:
    name: str
    bindings: frozenset[str]


def _matches(node: ast.expr, member: str, imports: _Imports) -> bool:
    if isinstance(node, ast.Name):
        return member in imports.get(node.id, ())
    return (
        isinstance(node, ast.Attribute)
        and node.attr == member
        and isinstance(node.value, ast.Name)
        and "os" in imports.get(node.value.id, ())
    )


def _key(node: ast.AST, imports: _Imports) -> ast.expr | None:
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load) and _matches(node.value, "environ", imports):
        return node.slice
    if isinstance(node, ast.Call):
        func = node.func
        if _matches(func, "getenv", imports) or (
            isinstance(func, ast.Attribute) and func.attr == "get" and _matches(func.value, "environ", imports)
        ):
            return node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "key"), None)
    return None


_Function = ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda


def _locals(fn: _Function) -> set[str]:
    args = fn.args
    names = {p.arg for p in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg) if p}
    external: set[str] = set()
    todo: list[ast.AST] = [fn.body] if isinstance(fn, ast.Lambda) else list(fn.body)
    while todo:
        n = todo.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
            continue
        if isinstance(n, ast.Lambda):
            continue
        if isinstance(n, ast.comprehension):
            todo.extend([n.iter, *n.ifs])
            continue
        if isinstance(n, (ast.Global, ast.Nonlocal)):
            external.update(n.names)
        elif isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            names.add(n.id)
        elif isinstance(n, ast.alias):
            names.add(n.asname or n.name.split(".")[0])
        elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name:
            names.add(n.name)
        todo.extend(ast.iter_child_nodes(n))
    return names - external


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
    pending: list[tuple[_Function, _Imports]] = []
    definitions: dict[tuple[int, str], _Function] = {}
    called: dict[_Function, _Imports] = {}
    class_scopes: dict[int, _Imports] = {}
    retained: list[_Imports] = []
    stack: list[tuple[ast.AST | _Join | _Bind, _Imports]] = [(tree, {})]
    while stack or pending:
        if not stack:
            fn, outer = pending.pop()
            local = outer.copy()
            _merge_bindings(local, called.pop(fn, {}))
            for name in _locals(fn):
                local.pop(name, None)
            retained.append(local)
            body = [fn.body] if isinstance(fn, ast.Lambda) else fn.body
            stack.extend((child, local) for child in reversed(body))
        node, imports = stack.pop()
        if isinstance(node, _Bind):
            imports[node.name] = node.bindings
            continue
        if isinstance(node, _Join):
            imports.clear()
            imports.update(node.body)
            _merge_bindings(imports, node.alternative)
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pending.append((node, class_scopes.get(id(imports), imports)))
            if not isinstance(node, ast.Lambda):
                definitions[id(imports), node.name] = node
                stack.append((ast.Name(id=node.name, ctx=ast.Store()), imports))
                if node.returns:
                    stack.append((node.returns, imports))
                stack.extend((expr, imports) for expr in node.decorator_list)
            stack.append((node.args, imports))
            continue
        if isinstance(node, ast.ClassDef):
            scope = imports.copy()
            retained.append(scope)
            class_scopes[id(scope)] = class_scopes.get(id(imports), imports)
            stack.append((ast.Name(id=node.name, ctx=ast.Store()), imports))
            stack.extend((s, scope) for s in reversed(node.body))
            stack.extend((e, imports) for e in (*node.keywords, *node.bases, *node.decorator_list))
            continue
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            definition = definitions.get((id(imports), node.func.id))
            if definition:
                _merge_bindings(called.setdefault(definition, {}), imports)
        if isinstance(node, ast.If):
            # Each alternative starts with the bindings before the conditional.
            body, other = imports.copy(), imports.copy()
            retained.extend((body, other))
            stack.append((_Join(body, other), imports))
            stack.extend((s, other) for s in reversed(node.orelse))
            stack.extend((s, body) for s in reversed(node.body))
            stack.append((node.test, imports))
            continue
        if isinstance(node, (ast.For, ast.AsyncFor)):
            body = imports.copy()
            retained.append(body)
            stack.extend((s, imports) for s in reversed(node.orelse))
            stack.append((_Join(body, imports.copy()), imports))
            stack.extend((s, body) for s in reversed(node.body))
            stack.extend([(node.target, body), (node.iter, imports)])
            continue
        if isinstance(node, ast.comprehension):
            stack.extend((s, imports) for s in reversed(node.ifs))
            stack.extend([(node.target, imports), (node.iter, imports)])
            continue
        if isinstance(node, ast.AnnAssign) and node.value is None:
            stack.append((node.annotation, imports))
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            imports.pop(node.id, None)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            imports.pop(node.name, None)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                if alias.name == "os":
                    imports[name] = frozenset({"os"})
                else:
                    imports.pop(name, None)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                name = alias.asname or alias.name
                if not node.level and node.module == "os" and alias.name in {"getenv", "environ"}:
                    imports[name] = frozenset({alias.name})
                else:
                    imports.pop(name, None)
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            bindings = (
                imports.get(node.value.id, frozenset())
                if isinstance(node.value, ast.Name)
                else frozenset(member for member in ("getenv", "environ") if _matches(node.value, member, imports))
            )
            for target in reversed(targets):
                stack.append(
                    (_Bind(target.id, bindings) if bindings and isinstance(target, ast.Name) else target, imports)
                )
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
