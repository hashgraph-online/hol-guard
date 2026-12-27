"""Identify a single local JSON write without assuming the exported data is public."""

from __future__ import annotations

import ast

from .mcp_stdio import has_source_encoding
from .process_file_script import static_file_body


def _output_line(body: list[ast.stmt]) -> int | None:
    if len(body) < 2:
        return None
    create, write = body[-2:]
    if not isinstance(create, ast.Assign) or len(create.targets) != 1 or not isinstance(create.targets[0], ast.Name):
        return None
    if ast.unparse(create.value) != "os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 384)":
        return None
    if not isinstance(write, ast.With) or len(write.items) != 1 or len(write.body) != 1:
        return None
    item = write.items[0]
    if ast.unparse(item.context_expr) != f"os.fdopen({create.targets[0].id}, 'w', encoding='utf-8')":
        return None
    statement = write.body[0]
    if not isinstance(item.optional_vars, ast.Name) or not isinstance(statement, ast.Expr):
        return None
    call = statement.value
    if not isinstance(call, ast.Call) or ast.unparse(call.func) != "json.dump" or len(call.args) != 2:
        return None
    if ast.unparse(call.args[1]) != item.optional_vars.id or not isinstance(call.args[0], ast.Name):
        return None
    if call.keywords and [ast.unparse(k) for k in call.keywords] != ["ensure_ascii=False"]:
        return None
    return call.lineno


def _contains_data(value: ast.expr, data: ast.expr) -> bool:
    """Accept direct data, its decoded text, or a field containing that data."""
    if value is data:
        return True
    if isinstance(value, ast.Dict):
        keys = [key.value for key in value.keys if isinstance(key, ast.Constant) and isinstance(key.value, str)]
        return len(set(keys)) == len(value.keys) and any(_contains_data(v, data) for v in value.values)
    if (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Attribute)
        and value.func.attr == "lower"
        and not value.args
        and not value.keywords
    ):
        return _contains_data(value.func.value, data)
    return (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Attribute)
        and value.func.value is data
        and value.func.attr == "decode"
        and not value.keywords
        and [ast.unparse(a) for a in value.args] in ([], ["'utf-8'"])
    )


def export_line(source: str) -> int | None:
    """Only accept closed helpers whose inputs are literals or members of one input ZIP."""
    if len(source) > 32768 or source.count("json.dump") != 1 or not source.isascii() or has_source_encoding(source):
        return None
    try:
        tree = ast.parse(source)
        nodes = list(ast.walk(tree))
        if not static_file_body(tree, nodes) or not any(
            isinstance(n, ast.Call)
            and ast.unparse(n.func) == "json.dump"
            and ast.get_source_segment(source, n.func) == "json.dump"
            for n in nodes
        ):
            return None
        # Do not treat ambient input or other command arguments as archive data.
        parents = {child: node for node in nodes for child in ast.iter_child_nodes(node)}
        for n in nodes:
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "sys":
                if n.attr == "exit":
                    continue
                arg = parents[n]
                call = parents.get(arg)
                if n.attr != "argv" or not isinstance(call, ast.Call) or call.args[:1] != [arg]:
                    return None
                expected = {"zipfile.ZipFile": "sys.argv[1]", "os.open": "sys.argv[2]"}
                if expected.get(ast.unparse(call.func)) != ast.unparse(arg):
                    return None
        imports = {a.name for stmt in tree.body if isinstance(stmt, ast.Import) for a in stmt.names}
        if "json" not in imports:
            return None
        body = [s for s in tree.body if not isinstance(s, ast.Import)]
        if len(body) == 1 and isinstance(body[0], ast.Try):
            block = body[0]
            if (
                block.finalbody
                or block.orelse
                or any(ast.unparse(s) not in {"sys.exit(1)", "sys.exit(2)"} for h in block.handlers for s in h.body)
            ):
                return None
            body = block.body
        archives = [
            n
            for n in nodes
            if isinstance(n, ast.With)
            and len(n.items) == 1
            and ast.unparse(n.items[0].context_expr) == "zipfile.ZipFile(sys.argv[1])"
        ]
        if not archives:
            if len(body) != 3 or not isinstance(body[0], ast.Assign) or len(body[0].targets) != 1:
                return None
            if not isinstance(body[0].targets[0], ast.Name):
                return None
            dumps = [n for n in nodes if isinstance(n, ast.Call) and ast.unparse(n.func) == "json.dump"]
            if len(dumps) != 1 or not dumps[0].args or ast.unparse(dumps[0].args[0]) != body[0].targets[0].id:
                return None
            if not isinstance(body[0].value, ast.List) or not all(
                isinstance(e, ast.Constant) and type(e.value) in (int, bool, float) for e in body[0].value.elts
            ):
                return None
            return _output_line(body)
        if len(archives) != 1 or "zipfile" not in imports or body[0] is not archives[0]:
            return None
        archive = archives[0].items[0].optional_vars
        if not isinstance(archive, ast.Name):
            return None
        # Restrict inputs across the entire module, including handlers and comprehensions.
        allowed = {
            "zipfile.ZipFile",
            "json.dump",
            "os.open",
            "os.fdopen",
            "os.path.splitext",
            "sys.exit",
            "sorted",
            f"{archive.id}.infolist",
            f"{archive.id}.read",
        }
        calls = [n for n in nodes if isinstance(n, ast.Call)]
        for call in calls:
            if ast.unparse(call.func) not in allowed and not (
                isinstance(call.func, ast.Attribute) and call.func.attr in {"append", "decode", "lower", "is_dir"}
            ):
                return None
        for method in ("os.open", "os.fdopen", "zipfile.ZipFile", f"{archive.id}.read"):
            if sum(ast.unparse(c.func) == method for c in calls) != 1:
                return None
        read = next(c for c in calls if ast.unparse(c.func) == f"{archive.id}.read")
        loops = [n for n in nodes if isinstance(n, (ast.For, ast.comprehension))]
        if len(loops) != 1 or not isinstance(loops[0].target, ast.Name):
            return None
        members = f"{archive.id}.infolist()"
        if ast.unparse(loops[0].iter) not in {members, f"sorted({members}, key=lambda info: info.filename)"}:
            return None
        member = loops[0].target.id
        if ast.unparse(read) != f"{archive.id}.read({member})":
            return None
        for name in (archive.id, member):
            if sum(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Store) for n in nodes) != 1:
                return None
        output_body = archives[0].body if len(body) == 1 else body
        line = _output_line(output_body)
        if line is None:
            return None
        dump = next(c for c in calls if ast.unparse(c.func) == "json.dump")
        payload = ast.unparse(dump.args[0])
        stores = [n for n in nodes if isinstance(n, ast.Name) and n.id == payload and isinstance(n.ctx, ast.Store)]
        if len(stores) != 1 or not isinstance(assignment := parents[stores[0]], ast.Assign):
            return None
        if isinstance(assignment.value, ast.ListComp):
            return line if _contains_data(assignment.value.elt, read) else None
        if not isinstance(assignment.value, ast.List) or assignment.value.elts:
            return None
        appends = [c for c in calls if ast.unparse(c.func) == f"{payload}.append"]
        if len(appends) != 1 or not isinstance(loops[0], ast.For) or appends[0] not in ast.walk(loops[0]):
            return None
        if len(appends[0].args) != 1 or appends[0].keywords:
            return None
        item = appends[0].args[0]
        if _contains_data(item, read):
            return line
        for stmt in loops[0].body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and _contains_data(stmt.value, read):
                target = stmt.targets[0]
                if (
                    isinstance(target, ast.Name)
                    and sum(
                        isinstance(n, ast.Name) and n.id == target.id and isinstance(n.ctx, ast.Store) for n in nodes
                    )
                    == 1
                    and any(
                        isinstance(n, ast.Name) and n.id == target.id and _contains_data(item, n)
                        for n in ast.walk(item)
                    )
                ):
                    return line
        return None
    except (SyntaxError, ValueError, RecursionError, IndexError, OverflowError):
        return None
