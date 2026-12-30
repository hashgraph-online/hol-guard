"""Recognize a literal FastMCP stdio entry point for local rule confirmation."""

import ast
import re


def has_source_encoding(source: str) -> bool:
    """A coding declaration can make Python parse different text than the UTF-8 scanner."""
    return any(re.match(r"^[ \t\f]*#.*?coding[:=]", line) for line in re.split(r"\r\n?|\n", source, maxsplit=2)[:2])


def _startup(source: str, *, discovery: bool) -> ast.Attribute | None:
    """Recognize an SDK server without importing or starting the scanned module."""
    if len(source) > 128 * 1024 or ".run(" not in source or "FastMCP" not in source:
        return None
    try:
        statements = ast.parse(source).body
    except (ValueError, SyntaxError, RecursionError):
        return None
    if len(statements) < 3:
        return None
    last = statements[-1]
    if isinstance(last, ast.If):
        test = last.test
        if not (
            not last.orelse
            and len(last.body) == 1
            and isinstance(test, ast.Compare)
            and isinstance(test.left, ast.Name)
            and test.left.id == "__name__"
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Eq)
            and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value == "__main__"
        ):
            return None
        last = last.body[0]
    if not isinstance(last, ast.Expr) or not isinstance(last.value, ast.Call):
        return None
    call = last.value
    method = call.func
    if not isinstance(method, ast.Attribute) or method.attr != "run" or not isinstance(method.value, ast.Name):
        return None
    if call.args or len(call.keywords) > 1:
        return None
    if call.keywords:
        transport = call.keywords[0]
        if transport.arg != "transport" or not isinstance(transport.value, ast.Constant):
            return None
        if transport.value.value != "stdio" and not (discovery and transport.value.value in ("sse", "streamable-http")):
            return None
    elif not discovery:
        return None
    receiver = method.value.id
    if receiver == "FastMCP":
        return None
    imported = initialized = False
    for node in statements[:-1]:
        if isinstance(node, ast.ImportFrom) and node.module == "mcp.server.fastmcp" and not node.level:
            if imported or len(node.names) != 1 or node.names[0].name != "FastMCP" or node.names[0].asname:
                return None
            imported = True
        elif isinstance(node, ast.Import | ast.ImportFrom):
            for alias in node.names:
                if (alias.asname or alias.name.split(".")[0]) in {"*", receiver, "FastMCP"}:
                    return None
        elif isinstance(node, ast.Assign) and imported and not initialized:
            if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name) or node.targets[0].id != receiver:
                return None
            init = node.value
            if not isinstance(init, ast.Call) or not isinstance(init.func, ast.Name) or init.func.id != "FastMCP":
                return None
            if init.keywords or len(init.args) > 1 or any(not isinstance(arg, ast.Constant) for arg in init.args):
                return None
            initialized = True
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            if node.name in {receiver, "FastMCP"} or not initialized:
                return None
            # Defaults, annotations and decorators run before the final call.
            expressions = [node.args, *node.decorator_list]
            if node.returns is not None:
                expressions.append(node.returns)
            if any(isinstance(part, ast.NamedExpr) for expr in expressions for part in ast.walk(expr)):
                return None
        elif not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)):
            return None
    return method if initialized else None


def is_fastmcp_entry(source: str) -> bool:
    """An implicit or network transport identifies source but cannot clear an analyzer finding."""
    return _startup(source, discovery=True) is not None


def mask_stdio_start(source: str) -> str | None:
    """Mask only the method token. Keep all comments, arguments and other code for rescanning."""
    if has_source_encoding(source):
        return None
    method = _startup(source, discovery=False)
    if method is None or method.end_lineno is None or method.end_col_offset is None:
        return None
    lines = source.encode().split(b"\n")
    line = lines[method.end_lineno - 1]
    end = method.end_col_offset
    if line[end - 4 : end + 1] != b".run(":
        return None
    lines[method.end_lineno - 1] = line[: end - 3] + b"___" + line[end:]
    return b"\n".join(lines).decode()
