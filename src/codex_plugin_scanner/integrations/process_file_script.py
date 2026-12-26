"""Static checks for an isolated Python file helper embedded in a JavaScript module."""

from __future__ import annotations

import ast
from typing import Any


def _text(node: Any) -> str:
    return bytes(node.text).decode()


def _raw(value: Any) -> bool:
    return (
        value.type == "call_expression"
        and len(value.named_children) == 2
        and _text(value.named_children[0]) == "String.raw"
        and value.named_children[1].type == "template_string"
        and all(part.type != "template_substitution" for part in value.named_children[1].named_children)
    )


def _inert(value: Any) -> bool:
    if value.type in {"arrow_function", "regex", "number", "string"} or _raw(value):
        return True
    if value.type == "binary_expression":
        return all(part.type == "number" for part in value.named_children)
    if value.type != "new_expression" or len(value.named_children) != 2:
        return False
    constructor, args = value.named_children
    if _text(constructor) != "Set" or args.type != "arguments" or len(args.named_children) != 1:
        return False
    array = args.named_children[0]
    return array.type == "array" and all(item.type == "string" for item in array.named_children)


def _inert_prefix(declaration: Any) -> bool:
    # Earlier module initialization must not have invoked user code or changed the tag.
    for statement in declaration.parent.parent.named_children:
        if statement.type in {"hash_bang_line", "comment", "function_declaration", "import_statement"}:
            continue
        if statement.type != "lexical_declaration" or not _text(statement).startswith("const "):
            return False
        for item in statement.named_children:
            if item.type != "variable_declarator" or item.named_children[0].type != "identifier":
                return False
            if item == declaration:
                return True
            if len(item.named_children) != 2 or not _inert(item.named_children[-1]):
                return False
    return False


_MODULES = {"sys", "os", "shutil", "zipfile", "json", "stat"}
_BUILTINS = {"len", "str", "any", "sorted"}
_ERRORS = {"AttributeError", "KeyError", "OSError", "UnicodeError", "ValueError"}
_FUNCTIONS = set(
    [
        "os.open",
        "os.close",
        "os.fdopen",
        "os.fstat",
        "os.path.dirname",
        "os.path.join",
        "os.path.splitext",
        "os.makedirs",
        "os.umask",
        "os.dup",
        "os.utime",
        "os.getuid",
        "stat.S_ISREG",
        "stat.S_IMODE",
        "shutil.copyfileobj",
        "zipfile.ZipFile",
        "json.load",
        "json.dump",
        "sys.exit",
    ]
)
_DATA = set(
    [
        "os.path",
        "os.O_RDONLY",
        "os.O_DIRECTORY",
        "os.O_EXCL",
        "os.O_NOFOLLOW",
        "os.O_NONBLOCK",
        "os.O_WRONLY",
        "os.O_CREAT",
        "sys.argv",
        "sys.stdin",
        "zipfile.BadZipFile",
    ]
)
_METHODS = set(
    ["split", "encode", "decode", "append", "infolist", "read", "write", "lower", "is_dir", "fileno", "flush"]
)
_FIELDS = set(
    ["filename", "st_mode", "st_nlink", "st_uid", "st_dev", "st_ino", "st_size", "st_atime_ns", "st_mtime_ns"]
)


def _literal_suffix_check(call: ast.Call) -> bool:
    if not isinstance(call.func, ast.Attribute) or call.func.attr != "endswith" or len(call.args) != 1 or call.keywords:
        return False
    receiver = call.func.value
    if isinstance(receiver, ast.Call):
        if (
            not isinstance(receiver.func, ast.Attribute)
            or receiver.func.attr != "lower"
            or receiver.args
            or receiver.keywords
        ):
            return False
        receiver = receiver.func.value
    if not isinstance(receiver, ast.Name):
        return False
    argument = call.args[0]
    suffixes = argument.elts if isinstance(argument, ast.Tuple) else [argument]
    return bool(suffixes) and all(isinstance(s, ast.Constant) and isinstance(s.value, str) for s in suffixes)


def static_file_script(declaration: Any, value: Any) -> bool:
    if not _raw(value) or not _inert_prefix(declaration):
        return False
    payload = _text(value.named_children[-1])[1:-1]
    if len(payload) > 32 * 1024 or "\r" in payload or "\u2028" in payload or "\u2029" in payload:
        return False
    tree = ast.parse(payload)
    nodes = list(ast.walk(tree))
    return static_file_body(tree, nodes)


def static_file_body(tree: ast.Module, nodes: list[ast.AST]) -> bool:
    if len(nodes) > 1500:
        return False
    parents = {child: node for node in nodes for child in ast.iter_child_nodes(node)}
    protected = _MODULES | _BUILTINS | _ERRORS
    locals_ = {n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    imported = {a.name for n in tree.body if isinstance(n, ast.Import) for a in n.names}
    if protected & locals_ or not {"os", "sys"} <= imported or not imported <= _MODULES:
        return False
    opened = False
    for n in nodes:
        if isinstance(
            n,
            (
                ast.ImportFrom,
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
                ast.Match,
                ast.Global,
                ast.Nonlocal,
                ast.NamedExpr,
                ast.Delete,
                ast.AnnAssign,
            ),
        ):
            return False
        if isinstance(n, ast.Import) and (parents[n] != tree or any(a.asname for a in n.names)):
            return False
        if isinstance(n, ast.ExceptHandler) and n.name:
            return False
        if isinstance(n, ast.Lambda) and ast.unparse(n) != "lambda info: info.filename":
            return False
        if isinstance(n, ast.Name):
            if n.id not in protected and n.id not in locals_ and n.id != "info":
                return False
            if n.id in _MODULES and (n.id not in imported or not isinstance(parents[n], ast.Attribute)):
                return False
            parent = parents[n]
            if n.id in _BUILTINS and not (isinstance(parent, ast.Call) and parent.func is n):
                return False
        if isinstance(n, ast.Subscript) and not isinstance(n.ctx, ast.Load):
            return False
        if isinstance(n, ast.Attribute):
            if not isinstance(n.ctx, ast.Load):
                return False
            parent = parents[n]
            if isinstance(parent, ast.Call) and parent.func is n:
                if n.attr not in _METHODS and ast.unparse(n) not in _FUNCTIONS and not _literal_suffix_check(parent):
                    return False
            elif n.attr not in _FIELDS and ast.unparse(n) not in _DATA:
                return False
        if isinstance(n, ast.Call):
            if not isinstance(n.func, ast.Attribute) and not (
                isinstance(n.func, ast.Name) and n.func.id in _BUILTINS | _ERRORS
            ):
                return False
            if ast.unparse(n.func) == "os.open":
                opened = True
    return opened
