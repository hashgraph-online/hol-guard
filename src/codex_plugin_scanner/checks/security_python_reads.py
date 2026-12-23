"""Report credential-shaped Python environment reads without disclosing names or values."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from ..models import Finding, Severity
from .security_shell_reads import _credential_name

_Imports = dict[str, frozenset[str]]
_Function = ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
_Definitions = dict[str, frozenset[_Function]]
_MAX_PYTHON_SOURCE_CHARS = 128 * 1024


def _merge_bindings(target: _Imports, other: _Imports) -> None:
    for name, bindings in other.items():
        current = target.get(name)
        if current != bindings:
            target[name] = bindings if current is None else current | bindings


@dataclass
class _Scope:
    imports: _Imports = field(default_factory=dict)
    definitions: _Definitions = field(default_factory=dict)
    lexical: _Scope | None = None
    literals: dict[str, str] = field(default_factory=dict)

    def branch(self) -> _Scope:
        return _Scope(self.imports.copy(), self.definitions.copy(), self.lexical or self, self.literals.copy())

    def forget(self, name: str) -> None:
        self.imports.pop(name, None)
        self.definitions.pop(name, None)
        self.literals.pop(name, None)


@dataclass
class _Fork:
    statement: ast.If | ast.For | ast.AsyncFor


@dataclass
class _ClassBody:
    definition: ast.ClassDef


@dataclass
class _Join:
    body: _Scope
    alternative: _Scope


@dataclass
class _Bind:
    name: str
    bindings: frozenset[str]
    definitions: frozenset[_Function] = frozenset()
    literal: str | None = None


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


def _literal_key(node: ast.expr, literals: dict[str, str]) -> str | None:
    # Interpret bounded literal strings only. Never execute package code.
    todo = [node]
    parts: list[str] = []
    size = 0
    for _ in range(64):
        if not todo:
            return "".join(parts)
        part = todo.pop()
        if isinstance(part, ast.BinOp) and isinstance(part.op, ast.Add):
            todo.extend((part.right, part.left))
        else:
            value = (
                literals.get(part.id)
                if isinstance(part, ast.Name)
                else (part.value if isinstance(part, ast.Constant) and isinstance(part.value, str) else None)
            )
            if value is None:
                return None
            size += len(value)
            if size > 4096:
                return None
            parts.append(value)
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


def _lambda_defaults(fn: ast.Lambda) -> list[ast.expr]:
    return [*fn.args.defaults, *(v for v in fn.args.kw_defaults if v is not None)]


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
            todo.extend(_lambda_defaults(n))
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
    if path.suffix != ".py" or ("getenv" not in content and "environ" not in content):
        return []
    if len(content) > _MAX_PYTHON_SOURCE_CHARS:
        return [
            Finding(
                rule_id="PYTHON_CREDENTIAL_READ_COVERAGE_LIMIT",
                severity=Severity.INFO,
                category="security",
                title="Python credential read analysis incomplete",
                description="This file exceeds the source size limit for Python credential read analysis.",
                remediation="Review this file for credential reads and where their values go.",
                file_path=path.as_posix(),
            )
        ]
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
    pending: list[tuple[_Function, _Scope]] = []
    called: dict[_Function, _Imports] = {}
    references: dict[_Function, set[str]] = {}
    stack: list[tuple[ast.AST | _Join | _Bind | _Fork | _ClassBody, _Scope]] = [(tree, _Scope())]
    while stack or pending:
        if not stack:
            fn, outer = pending.pop()
            references.pop(fn, None)
            scope = _Scope(outer.imports.copy(), literals=outer.literals.copy())
            _merge_bindings(scope.imports, called.pop(fn, {}))
            for name in _locals(fn, postponed):
                scope.forget(name)
            body = [fn.body] if isinstance(fn, ast.Lambda) else fn.body
            stack.extend((child, scope) for child in reversed(body))
        node, scope = stack.pop()
        imports = scope.imports
        if isinstance(node, _Bind):
            scope.forget(node.name)
            if node.bindings:
                imports[node.name] = node.bindings
            if node.definitions:
                scope.definitions[node.name] = node.definitions
            if node.literal is not None:
                scope.literals[node.name] = node.literal
            continue
        if isinstance(node, _Join):
            imports.clear()
            imports.update(node.body.imports)
            _merge_bindings(imports, node.alternative.imports)
            scope.definitions.clear()
            scope.definitions.update(node.body.definitions)
            for name, definitions in node.alternative.definitions.items():
                scope.definitions[name] = scope.definitions.get(name, frozenset()) | definitions
            scope.literals.clear()
            scope.literals.update(
                (name, value)
                for name, value in node.body.literals.items()
                if node.alternative.literals.get(name) == value
            )
            continue
        if isinstance(node, _Fork):
            stmt = node.statement
            body = scope.branch()
            other = scope.branch()
            if isinstance(stmt, ast.If):
                stack.append((_Join(body, other), scope))
                stack.extend((s, other) for s in reversed(stmt.orelse))
            else:
                stack.extend((s, scope) for s in reversed(stmt.orelse))
                stack.append((_Join(body, other), scope))
            stack.extend((s, body) for s in reversed(stmt.body))
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                stack.append((stmt.target, body))
            continue
        if isinstance(node, _ClassBody):
            definition = node.definition
            child = _Scope(imports.copy(), lexical=scope.lexical or scope, literals=scope.literals.copy())
            stack.append((ast.Name(id=definition.name, ctx=ast.Store()), scope))
            stack.extend((s, child) for s in reversed(definition.body))
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pending.append((node, scope.lexical or scope))
            if not isinstance(node, ast.Lambda):
                stack.append((_Bind(node.name, frozenset(), frozenset({node})), scope))
                stack.extend((e, scope) for e in reversed(_definition_header(node, postponed)))
            else:
                stack.extend((e, scope) for e in reversed(_lambda_defaults(node)))
            continue
        if isinstance(node, ast.ClassDef):
            stack.append((_ClassBody(node), scope))
            stack.extend((e, scope) for e in reversed(_definition_header(node, postponed)))
            continue
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            for definition in scope.definitions.get(node.func.id, ()):
                if definition not in references:
                    references[definition] = {
                        n.id for n in ast.walk(definition) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
                    }
                _merge_bindings(
                    called.setdefault(definition, {}),
                    {name: imports[name] for name in references[definition] if name in imports},
                )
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
            scope.forget(node.id)
        elif (isinstance(node, ast.ExceptHandler) and node.name) or (
            isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name
        ):
            scope.forget(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            scope.forget(node.rest)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                scope.forget(name)
                if alias.name == "os":
                    imports[name] = frozenset({"os"})
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                name = alias.asname or alias.name
                scope.forget(name)
                if not node.level and node.module == "os" and alias.name in {"getenv", "environ"}:
                    imports[name] = frozenset({alias.name})
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            bindings = (
                imports.get(node.value.id, frozenset())
                if isinstance(node.value, ast.Name)
                else frozenset(member for member in ("getenv", "environ") if _matches(node.value, member, imports))
            )
            definitions = (
                scope.definitions.get(node.value.id, frozenset()) if isinstance(node.value, ast.Name) else frozenset()
            )
            literal = _literal_key(node.value, scope.literals)
            for target in reversed(targets):
                stack.append(
                    (
                        _Bind(target.id, bindings, definitions, literal) if isinstance(target, ast.Name) else target,
                        scope,
                    )
                )
            stack.append((node.value, scope))
            continue
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            scope = _Scope(imports.copy(), scope.definitions.copy(), literals=scope.literals.copy())
            stack.extend(
                (child, scope) for child in ast.iter_child_nodes(node) if not isinstance(child, ast.comprehension)
            )
            stack.extend((gen, scope) for gen in reversed(node.generators))
            continue
        stack.extend((child, scope) for child in reversed(list(ast.iter_child_nodes(node))))
        key = _key(node, imports)
        if key is not None:
            value = _literal_key(key, scope.literals)
            if value is not None and _credential_name(value):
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
