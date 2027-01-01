"""Bounded non-executing CPython parser observations for the native scanner."""

from __future__ import annotations

import ast
from typing import cast

MAX_RUNTIME_SOURCE = 128 * 1024
MAX_SYMBOLIC_SOURCE = 1_048_576


def _tag(kind, value):
    return {kind: value}


def _parameters(args):
    return [
        p.arg
        for p in (
            *args.posonlyargs,
            *args.args,
            *args.kwonlyargs,
            args.vararg,
            args.kwarg,
        )
        if p
    ]


def _header(node, postponed):
    if isinstance(node, ast.ClassDef):
        return [*node.decorator_list, *node.bases, *node.keywords]
    args = node.args
    defaults = [*args.defaults, *(v for v in args.kw_defaults if v is not None)]
    if isinstance(node, ast.Lambda):
        return defaults
    result = [*node.decorator_list, *defaults]
    if not postponed:
        result.extend(
            p.annotation
            for p in (
                *args.posonlyargs,
                *args.args,
                *args.kwonlyargs,
                args.vararg,
                args.kwarg,
            )
            if p is not None and p.annotation is not None
        )
        if node.returns:
            result.append(node.returns)
    return result


def _expr(node):
    if isinstance(node, ast.Name):
        return _tag("Name", node.id)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return _tag("Text", node.value)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _tag("Add", [_expr(node.left), _expr(node.right)])
    return "Other"


def _access(node):
    if isinstance(node, ast.Name):
        return _tag("Name", node.id)
    if isinstance(node, ast.Attribute):
        return _tag("Attribute", [_access(node.value), node.attr])
    return "Other"


class FactLimitError(ValueError):
    pass


class ParserFacts:
    def __init__(self, tree):
        self.postponed = any(
            isinstance(n, ast.ImportFrom) and n.module == "__future__" and any(a.name == "annotations" for a in n.names)
            for n in tree.body
        )
        self.functions = {}
        self.ids = {
            id(n): i + 1
            for i, n in enumerate(
                n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
            )
        }
        self.budget = 65_536

    def spend(self):
        self.budget -= 1
        if self.budget < 0:
            raise FactLimitError("Python parser fact budget")

    def local(self, n):
        self.spend()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return _tag(
                "Definition",
                {
                    "name": n.name,
                    "header": [self.local(x) for x in _header(n, self.postponed)],
                },
            )
        if isinstance(n, ast.Lambda):
            return _tag("LambdaDefaults", [self.local(x) for x in _header(n, self.postponed)])
        if isinstance(n, ast.comprehension):
            return _tag("ComprehensionInputs", [self.local(x) for x in (n.iter, *n.ifs)])
        if isinstance(n, (ast.Global, ast.Nonlocal)):
            return _tag("External", n.names)
        name = None
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            name = n.id
        elif isinstance(n, ast.alias):
            name = n.asname or n.name.split(".")[0]
        elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name:
            name = n.name
        elif isinstance(n, ast.MatchMapping) and n.rest:
            name = n.rest
        children = [self.local(x) for x in ast.iter_child_nodes(n)]
        return _tag("Bind", {"name": name, "children": children}) if name is not None else _tag("Children", children)

    def nodes(self, values):
        return [self.node(n) for n in values]

    def node(self, n):
        self.spend()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            identifier = self.ids[id(n)]
            args = n.args
            body = [n.body] if isinstance(n, ast.Lambda) else n.body
            self.functions[identifier] = {
                "positional_only": [x.arg for x in args.posonlyargs],
                "regular": [x.arg for x in args.args],
                "keyword_only": [x.arg for x in args.kwonlyargs],
                "used": sorted({v.id for v in ast.walk(n) if isinstance(v, ast.Name) and isinstance(v.ctx, ast.Load)}),
                "parameters": _parameters(args),
                "local_tree": [self.local(x) for x in body],
                "body": self.nodes(body),
            }
            return _tag(
                "Definition",
                {
                    "id": identifier,
                    "name": None if isinstance(n, ast.Lambda) else n.name,
                    "header": self.nodes(_header(n, self.postponed)),
                },
            )
        if isinstance(n, ast.ClassDef):
            return _tag(
                "Class",
                {
                    "name": n.name,
                    "header": self.nodes(_header(n, self.postponed)),
                    "body": self.nodes(n.body),
                },
            )
        if isinstance(n, ast.If):
            return _tag(
                "If",
                {
                    "test": self.node(n.test),
                    "body": self.nodes(n.body),
                    "alternative": self.nodes(n.orelse),
                },
            )
        if isinstance(n, (ast.For, ast.AsyncFor, ast.While)):
            test = n.test if isinstance(n, ast.While) else n.iter
            body = n.body if isinstance(n, ast.While) else [n.target, *n.body]
            return _tag(
                "Loop",
                {
                    "test": self.node(test),
                    "target": None,
                    "body": self.nodes(body),
                    "alternative": self.nodes(n.orelse),
                },
            )
        if isinstance(n, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            try_node = cast(ast.Try, n)
            return _tag(
                "Try",
                {
                    "body": self.nodes(try_node.body),
                    "handlers": [self.nodes([h]) for h in try_node.handlers],
                    "success": self.nodes(try_node.orelse),
                    "final_body": self.nodes(try_node.finalbody),
                },
            )
        if isinstance(n, ast.ExceptHandler):
            forget = [_tag("Forget", n.name)] if n.name else []
            return _tag(
                "Sequence",
                [
                    *self.nodes([n.type] if n.type else []),
                    *forget,
                    *self.nodes(n.body),
                    *forget,
                ],
            )
        if isinstance(n, ast.comprehension):
            return _tag("Sequence", self.nodes((n.iter, n.target, *n.ifs)))
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            children = [k for k in ast.iter_child_nodes(n) if not isinstance(k, ast.comprehension)]
            return _tag("Comprehension", self.nodes([*n.generators, *reversed(children)]))
        if isinstance(n, ast.AnnAssign) and n.value is None:
            return self.node(n.annotation) if not self.postponed else _tag("Sequence", [])
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            return _tag("Forget", n.id)
        if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
            return _tag(
                "Sequence",
                [_tag("Forget", n.name), *self.nodes(ast.iter_child_nodes(n))],
            )
        if isinstance(n, ast.MatchMapping) and n.rest:
            return _tag(
                "Sequence",
                [_tag("Forget", n.rest), *self.nodes(ast.iter_child_nodes(n))],
            )
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            rows = []
            for a in n.names:
                bindings = (
                    ["os"]
                    if isinstance(n, ast.Import) and a.name == "os"
                    else (
                        [a.name]
                        if isinstance(n, ast.ImportFrom)
                        and not n.level
                        and n.module == "os"
                        and a.name in ("getenv", "environ")
                        else []
                    )
                )
                rows.append(_tag("Import", [a.asname or a.name.split(".")[0], bindings]))
            return _tag("Sequence", rows)
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            return _tag(
                "Assignment",
                {
                    "targets": [
                        _tag("Name", t.id) if isinstance(t, ast.Name) else _tag("Other", self.node(t)) for t in targets
                    ],
                    "literal": _expr(n.value),
                    "access": _access(n.value),
                    "rhs": self.node(n.value),
                },
            )
        if isinstance(n, ast.Call):
            rows = []
            if isinstance(n.func, ast.Name):
                rows.append(
                    _tag(
                        "Call",
                        {
                            "name": n.func.id,
                            "positional": [
                                "Starred" if isinstance(v, ast.Starred) else _tag("Value", _expr(v)) for v in n.args
                            ],
                            "keywords": [[k.arg, _expr(k.value)] for k in n.keywords],
                        },
                    )
                )
            candidate = _tag(
                "Call",
                {
                    "function": _access(n.func),
                    "arguments": [[v.lineno, _expr(v)] for v in n.args],
                    "keywords": [[k.arg, [k.value.lineno, _expr(k.value)]] for k in n.keywords],
                },
            )
            return _tag(
                "Sequence",
                [
                    *rows,
                    _tag(
                        "Access",
                        {
                            "candidate": candidate,
                            "children": self.nodes(ast.iter_child_nodes(n)),
                        },
                    ),
                ],
            )
        if isinstance(n, ast.Subscript):
            return _tag(
                "Access",
                {
                    "candidate": _tag(
                        "Subscript",
                        {
                            "value": _access(n.value),
                            "load": isinstance(n.ctx, ast.Load),
                            "key": [n.slice.lineno, _expr(n.slice)],
                        },
                    ),
                    "children": self.nodes(ast.iter_child_nodes(n)),
                },
            )
        return _tag("Sequence", self.nodes(ast.iter_child_nodes(n)))


def collect(content):
    """Return static syntax facts; parse failure remains explicit."""
    if len(content) > MAX_RUNTIME_SOURCE:
        return {"state": "size_limit"}
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, OverflowError, UnicodeError):
        return {"state": "parse_or_fact_limit"}
    try:
        facts = ParserFacts(tree)
        root = facts.node(tree)
    except (FactLimitError, RecursionError, OverflowError):
        # A legitimate Python parse can exceed the transport's fact shape.
        # The historical scanner still owns this positive compatibility case.
        return {"state": "native_fact_limit"}
    return {"state": "parsed", "root": root, "functions": facts.functions}
