"""Report credential-shaped Python environment reads without disclosing names or values."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from ..models import Finding, Severity
from .security_shell_reads import _credential_name

_Imports = dict[str, frozenset[str]]
_Function = ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda


def _merge_bindings(target: _Imports, other: _Imports) -> None:
    for name, bindings in other.items():
        current = target.get(name)
        if current != bindings:
            target[name] = bindings if current is None else current | bindings


@dataclass
class _Scope:
    imports: _Imports = field(default_factory=dict)
    definitions: dict[str, _Function] = field(default_factory=dict)
    lexical: _Scope | None = None

    def branch(self) -> _Scope:
        return _Scope(self.imports.copy(), self.definitions, self.lexical or self)


@dataclass
class _Fork:
    statement: ast.If | ast.For | ast.AsyncFor


@dataclass
class _ClassBody:
    definition: ast.ClassDef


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


def _definition_header(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef, postponed: bool) -> list[ast.AST]:
    if isinstance(node, ast.ClassDef):
        return [*node.decorator_list, *node.bases, *node.keywords]
    args = node.args
    header: list[ast.AST] = [*node.decorator_list, *args.defaults, *(v for v in args.kw_defaults if v is not None)]
    if not postponed:
        header.extend(
            p.annotation
            for p in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg)
            if p is not None and p.annotation is not None
        )
        if node.returns:
            header.append(node.returns)
    return header


def _locals(fn: _Function, postponed: bool) -> set[str]:
    args = fn.args
    names = {p.arg for p in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg) if p}
    external: set[str] = set()
    todo: list[ast.AST] = [fn.body] if isinstance(fn, ast.Lambda) else list(fn.body)
    while todo:
        n = todo.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
            todo.extend(_definition_header(n, postponed))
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
        elif isinstance(n, ast.MatchMapping) and n.rest:
            names.add(n.rest)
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
    postponed = any(
        isinstance(s, ast.ImportFrom) and s.module == "__future__" and any(a.name == "annotations" for a in s.names)
        for s in tree.body
    )
    # Visit defaults and decorators immediately. Function bodies look up globals
    # when called, so resolve them after the enclosing scope has been visited.
    pending: list[tuple[_Function, _Imports]] = []
    called: dict[_Function, _Imports] = {}
    stack: list[tuple[ast.AST | _Join | _Bind | _Fork | _ClassBody, _Scope]] = [(tree, _Scope())]
    while stack or pending:
        if not stack:
            fn, outer = pending.pop()
            local = outer.copy()
            _merge_bindings(local, called.pop(fn, {}))
            for name in _locals(fn, postponed):
                local.pop(name, None)
            scope = _Scope(local)
            body = [fn.body] if isinstance(fn, ast.Lambda) else fn.body
            stack.extend((child, scope) for child in reversed(body))
        node, scope = stack.pop()
        imports = scope.imports
        if isinstance(node, _Bind):
            imports[node.name] = node.bindings
            continue
        if isinstance(node, _Join):
            imports.clear()
            imports.update(node.body)
            _merge_bindings(imports, node.alternative)
            continue
        if isinstance(node, _Fork):
            stmt = node.statement
            body = scope.branch()
            other = scope.branch()
            if isinstance(stmt, ast.If):
                stack.append((_Join(body.imports, other.imports), scope))
                stack.extend((s, other) for s in reversed(stmt.orelse))
            else:
                stack.extend((s, scope) for s in reversed(stmt.orelse))
                stack.append((_Join(body.imports, other.imports), scope))
            stack.extend((s, body) for s in reversed(stmt.body))
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                stack.append((stmt.target, body))
            continue
        if isinstance(node, _ClassBody):
            definition = node.definition
            child = _Scope(imports.copy(), lexical=scope.lexical or scope)
            stack.append((ast.Name(id=definition.name, ctx=ast.Store()), scope))
            stack.extend((s, child) for s in reversed(definition.body))
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pending.append((node, (scope.lexical or scope).imports))
            if not isinstance(node, ast.Lambda):
                scope.definitions[node.name] = node
                stack.append((ast.Name(id=node.name, ctx=ast.Store()), scope))
                stack.extend((e, scope) for e in reversed(_definition_header(node, postponed)))
            else:
                stack.extend((e, scope) for e in [*node.args.defaults, *(v for v in node.args.kw_defaults if v)])
            continue
        if isinstance(node, ast.ClassDef):
            stack.append((_ClassBody(node), scope))
            stack.extend((e, scope) for e in reversed(_definition_header(node, postponed)))
            continue
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            definition = scope.definitions.get(node.func.id)
            if definition:
                _merge_bindings(called.setdefault(definition, {}), imports)
        if isinstance(node, ast.If):
            stack.extend([(_Fork(node), scope), (node.test, scope)])
            continue
        if isinstance(node, (ast.For, ast.AsyncFor)):
            stack.extend([(_Fork(node), scope), (node.iter, scope)])
            continue
        if isinstance(node, ast.comprehension):
            stack.extend((s, scope) for s in reversed(node.ifs))
            stack.extend([(node.target, scope), (node.iter, scope)])
            continue
        if isinstance(node, ast.AnnAssign) and node.value is None:
            if not postponed:
                stack.append((node.annotation, scope))
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            imports.pop(node.id, None)
        elif (isinstance(node, ast.ExceptHandler) and node.name) or (
            isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name
        ):
            imports.pop(node.name, None)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            imports.pop(node.rest, None)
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
                    (_Bind(target.id, bindings) if bindings and isinstance(target, ast.Name) else target, scope)
                )
            stack.append((node.value, scope))
            continue
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            scope = scope.branch()
            stack.extend(
                (child, scope) for child in ast.iter_child_nodes(node) if not isinstance(child, ast.comprehension)
            )
            stack.extend((gen, scope) for gen in reversed(node.generators))
            continue
        stack.extend((child, scope) for child in reversed(list(ast.iter_child_nodes(node))))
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
