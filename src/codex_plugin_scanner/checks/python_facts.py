"""Bounded non-executing CPython parser observations for the native scanner."""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import cast

from .python_fact_wire import IfChain, UsedNameMask, dense_names
from .python_fact_wire import pack_facts as pack_facts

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
    # The native literal evaluator inspects at most 64 parts. A larger
    # expression cannot yield a known literal there, even if it is syntactically valid.
    pending = [node]
    count = 0
    while pending:
        part = pending.pop()
        count += 1
        if count > 64:
            return "Other"
        if isinstance(part, ast.BinOp) and isinstance(part.op, ast.Add):
            pending.extend((part.left, part.right))

    def build(part):
        if isinstance(part, ast.Name):
            return _tag("Name", part.id)
        if isinstance(part, ast.Constant) and isinstance(part.value, str):
            return _tag("Text", part.value)
        if isinstance(part, ast.BinOp) and isinstance(part.op, ast.Add):
            return _tag("Add", [build(part.left), build(part.right)])
        return "Other"

    return build(node)


def _access(node, depth=0):
    if isinstance(node, ast.Name):
        return _tag("Name", node.id)
    if isinstance(node, ast.Attribute) and depth < 2:
        return _tag("Attribute", [_access(node.value, depth + 1), node.attr])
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
        # Each unique CPython parser node is visited once per fact family,
        # rather than recursing through language nesting or repeated headers.
        # Each structural traversal charges each distinct AST node at most
        # once. The used-name walk charges each occurrence within its nearest
        # enclosing function once, plus one extra pop per nested function:
        # postorder guarantees its complete descendant set is cached before
        # the enclosing walk reaches that boundary. ast.walk counts shared
        # CPython operator/context occurrences, so 4N covers all three walks.
        self.budget = 4 * sum(1 for _ in ast.walk(tree)) + 4
        self._nodes_cache = {}
        self._locals_cache = {}
        self._used_cache: dict[int, UsedNameMask] = {}
        self.used_name_table = sorted(
            {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
        )
        self._name_ids = {name: index for index, name in enumerate(self.used_name_table)}
        self._used_width = (len(self.used_name_table) + 7) // 8
        self._used_intern: dict[UsedNameMask, UsedNameMask] = {}
        # Charge unique compact masks, not the expanded transitive name sets.
        self._used_memory = 16 * 1024 * 1024

    def spend(self):
        self.budget -= 1
        if self.budget < 0:
            raise FactLimitError("Python parser fact budget")

    def _postorder(self, n, cache, project):
        pending = [(n, False)]
        while pending:
            item, ready = pending.pop()
            key = id(item)
            if key in cache:
                continue
            if ready:
                cache[key] = project(item)
            else:
                pending.append((item, True))
                pending.extend((child, False) for child in ast.iter_child_nodes(item) if id(child) not in cache)
        return cache[id(n)]

    def local(self, n):
        return self._postorder(n, self._locals_cache, self._local)

    def _local(self, n):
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
            children = []
            for x in _header(n, self.postponed):
                child = self.local(x)
                if isinstance(child, dict) and set(child) == {"Children"}:
                    children.extend(child["Children"])
                else:
                    children.append(child)
            return _tag("Children", children)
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
        children = []
        for x in ast.iter_child_nodes(n):
            child = self.local(x)
            if isinstance(child, dict) and set(child) == {"Children"}:
                children.extend(child["Children"])
            else:
                children.append(child)
        return _tag("Bind", {"name": name, "children": children}) if name is not None else _tag("Children", children)

    def nodes(self, values):
        # Sequence nodes have no scope or authority of their own. Flatten them
        # in original source order and retain all semantic nodes.
        rows = []
        for n in values:
            value = self.node(n)
            if isinstance(value, dict) and set(value) == {"Sequence"}:
                rows.extend(value["Sequence"])
            else:
                rows.append(value)
        return rows

    def node(self, n):
        return self._postorder(n, self._nodes_cache, self._node)

    def used_names(self, n):
        # Each nested completed boundary contributes its shared sparse or
        # dense membership, without retaining another expanded name set.
        indices = set()
        dense = 0
        has_dense = False
        pending = [n]
        while pending:
            item = pending.pop()
            self.spend()
            if item is not n and id(item) in self._used_cache:
                observed = self._used_cache[id(item)].bits
                if isinstance(observed, tuple):
                    indices.update(observed)
                else:
                    dense |= observed
                    has_dense = True
                continue
            if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load):
                indices.add(self._name_ids[item.id])
            pending.extend(ast.iter_child_nodes(item))
        bits: int | tuple[int, ...]
        if has_dense or len(indices) * 4 >= self._used_width:
            bits = dense | dense_names(indices, self._used_width)
        else:
            bits = tuple(sorted(indices))
        mask = UsedNameMask(bits)
        result = self._used_intern.get(mask)
        if result is None:
            self._used_memory -= sys.getsizeof(mask) + sys.getsizeof(bits)
            if self._used_memory < 0:
                raise FactLimitError("Python used-name memory budget")
            self._used_intern[mask] = result = mask
        self._used_cache[id(n)] = result
        return result

    def _node(self, n):
        self.spend()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            identifier = self.ids[id(n)]
            args = n.args
            body = [n.body] if isinstance(n, ast.Lambda) else n.body
            self.functions[str(identifier)] = {
                "positional_only": [x.arg for x in args.posonlyargs],
                "regular": [x.arg for x in args.args],
                "keyword_only": [x.arg for x in args.kwonlyargs],
                "used": self.used_names(n),
                "parameters": _parameters(args),
                "local_tree": [self.local(x) for x in body],
                "body": self.nodes(body),
            }
            header = self.nodes(_header(n, self.postponed))
            if isinstance(n, ast.Lambda):
                # A lambda definition has no post-header name binding. Its
                # deferred registration followed by the defaults is precisely
                # the native sequence order; flatten nested defaults.
                return _tag("Sequence", [_tag("Definition", {"id": identifier, "name": None, "header": []}), *header])
            return _tag("Definition", {"id": identifier, "name": n.name, "header": header})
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
            branch: dict[str, object] = {"test": self.node(n.test), "body": self.nodes(n.body)}
            alternative = self.nodes(n.orelse)
            tail = alternative[0] if len(alternative) == 1 and isinstance(alternative[0], IfChain) else alternative
            return IfChain(branch, tail)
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
                if isinstance(n, ast.Import) and a.name == "os":
                    bindings = ["os"]
                elif (
                    isinstance(n, ast.ImportFrom)
                    and not n.level
                    and n.module == "os"
                    and a.name in ("getenv", "environ")
                ):
                    bindings = [a.name]
                else:
                    bindings = []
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
                    _tag("Access", {"candidate": candidate, "children": []}),
                    *self.nodes(ast.iter_child_nodes(n)),
                ],
            )
        if isinstance(n, ast.Subscript):
            candidate = _tag(
                "Subscript",
                {
                    "value": _access(n.value),
                    "load": isinstance(n.ctx, ast.Load),
                    "key": [n.slice.lineno, _expr(n.slice)],
                },
            )
            # Access visits its candidate before its children in the same scope.
            # Flatten that order rather than growing a recursive value for each index.
            return _tag(
                "Sequence",
                [_tag("Access", {"candidate": candidate, "children": []}), *self.nodes(ast.iter_child_nodes(n))],
            )
        return _tag("Sequence", self.nodes(ast.iter_child_nodes(n)))


def collect(content):
    """Return static syntax facts; parse failure remains explicit."""
    if len(content) > MAX_RUNTIME_SOURCE:
        return {"state": "size_limit"}
    try:
        tree = ast.parse(content)
    except MemoryError:
        return {"state": "native_fact_limit"}
    except (SyntaxError, ValueError, RecursionError, OverflowError, UnicodeError):
        return {"state": "parse_or_fact_limit"}
    try:
        facts = ParserFacts(tree)
        root = facts.node(tree)
    except (FactLimitError, RecursionError, OverflowError, MemoryError):
        # A legitimate Python parse can exceed the transport's fact shape.
        # Preserve the incomplete state so the scanner refuses an unchecked result.
        return {"state": "native_fact_limit"}
    return {"state": "parsed", "root": root, "functions": facts.functions, "used_name_table": facts.used_name_table}


def python_symbolic_reference_spans(relative_path: Path, content: str) -> frozenset[tuple[int, int]]:
    """Prove complete Python assignment values before allowing newline termination."""
    if relative_path.suffix.lower() != ".py" or "$ARGUMENTS" not in content or len(content) > MAX_SYMBOLIC_SOURCE:
        return frozenset()
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, UnicodeError):
        return frozenset()
    # AST positions use physical universal newlines, not Unicode separators
    # that str.splitlines() also treats as line boundaries inside strings.
    offsets = [0, *(match.end() for match in re.finditer(r"\r\n|\r|\n", content))]
    spans = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        value = node.value
        if not (
            isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and value.value == "$ARGUMENTS"
            and value.lineno == value.end_lineno
            and value.end_col_offset is not None
        ):
            continue
        if not 1 <= value.lineno <= len(offsets):
            continue
        line_start = offsets[value.lineno - 1]
        line_end = offsets[value.lineno] if value.lineno < len(offsets) else len(content)
        line = content[line_start:line_end].encode("utf-8")
        if not 0 <= value.col_offset <= value.end_col_offset <= len(line):
            continue
        try:
            start = line_start + len(line[: value.col_offset].decode("utf-8"))
            end = line_start + len(line[: value.end_col_offset].decode("utf-8"))
        except UnicodeDecodeError:
            continue
        spans.add((start, end))
    return frozenset(spans)
