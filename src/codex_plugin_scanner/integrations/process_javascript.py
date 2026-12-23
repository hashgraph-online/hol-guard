"""Inspect child_process imports, argument arrays and local forwarding functions."""

from __future__ import annotations

import ast
from importlib import import_module
from typing import Any

from .process_evidence import ProcessEvidence

_REFERENCES = {"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}


def _walk(root: Any) -> list[Any]:
    pending = [root]
    result = []
    while pending:
        node = pending.pop()
        result.append(node)
        pending.extend(node.named_children)
    return result


def _text(node: Any) -> str:
    return bytes(node.text).decode()


def _fixed_python(ref: Any, nodes: list[Any], exports: list[int]) -> bool:
    if ref.type != "identifier":
        return False
    definitions = [n for n in nodes if n.type == "variable_declarator" and _text(n.named_children[0]) == _text(ref)]
    if len(definitions) != 1 or definitions[0].parent.parent.type != "program":
        return False
    declaration = definitions[0]
    # A parameter or local binding can shadow a module constant.
    if any(
        node.type in {"identifier", "shorthand_property_identifier_pattern"}
        and _text(node) == _text(ref)
        and node not in (ref, declaration.named_children[0])
        for node in nodes
    ):
        return False
    if not _text(declaration.parent).startswith("const "):
        return False
    literal = declaration.child_by_field_name("value")
    if literal is not None and literal.type == "call_expression":
        from .process_file_script import static_file_script

        if not static_file_script(declaration, literal):
            return False
        from .json_export import export_line

        template = literal.named_children[-1]
        line = export_line(_text(template)[1:-1])
        if line is not None:
            exports.append(template.start_point[0] + line)
        return True
    if literal is None or literal.type not in {"template_string", "string"}:
        # An invocation, including a tagged template, depends on a runtime binding.
        return False
    if any(n.type in {"template_substitution", "escape_sequence"} for n in literal.named_children):
        return False
    raw = _text(literal)
    payload = raw[1:-1]
    # Do not guess how the runtime decodes escapes or normalizes line endings.
    if "\\" in payload or "\r" in payload:
        return False
    return _literal_python_body(ast.parse(payload))


def _literal_python_body(body: ast.Module) -> bool:
    """Prove only a tiny literal program, not arbitrary Python call semantics."""
    statements = body.body
    if len(statements) == 1 and isinstance(statements[0], ast.Pass):
        return True
    if len(statements) != 2:
        return False
    source, statement = statements
    if not isinstance(source, ast.Import):
        return False
    if len(source.names) != 1 or source.names[0].name != "sys" or source.names[0].asname is not None:
        return False
    if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
        return False
    call = statement.value
    return (
        isinstance(call.func, ast.Attribute)
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id == "sys"
        and call.func.attr == "exit"
        and not call.keywords
        and len(call.args) == 1
        and isinstance(call.args[0], ast.Constant)
        and type(call.args[0].value) is int
    )


def _fixed_args(args: list[Any], nodes: list[Any], exports: list[int]) -> bool:
    if len(args) < 2 or args[0].type != "string" or args[1].type != "array":
        return False
    program = _text(args[0])[1:-1]
    elements = args[1].named_children
    if any(n.type in {"spread_element", "comment"} for n in elements):
        return False
    prefix = {"zip": ["-q", "-X", "-@"], "unzip": ["-tq"], "python3": ["-I", "-S", "-c"]}.get(program)
    if not prefix or len(elements) <= len(prefix):
        return False
    if any(n.type != "string" or _text(n)[1:-1] != flag for n, flag in zip(elements, prefix, strict=False)):
        return False
    if program == "python3":
        return _fixed_python(elements[3], nodes, exports)
    return len(elements) == len(prefix) + 1 and elements[-1].type == "identifier"


def _inherited_environment(ref: Any, nodes: list[Any], edits: dict[Any, str]) -> bool:
    if ref.type != "identifier":
        return False
    definitions = 0
    for n in nodes:
        if n.type not in {
            "identifier",
            "shorthand_property_identifier",
            "shorthand_property_identifier_pattern",
        } or _text(n) != _text(ref):
            continue
        parent = n.parent
        if (
            parent.type == "variable_declarator"
            and _text(parent.parent).startswith("const ")
            and (parent.parent.parent.type == "program" and _text(parent.named_children[-1]) == "{ ...process.env }")
        ):
            definitions += 1
            edits[ref] = _text(ref)
        elif (parent.type == "pair" and _text(parent.named_children[0]) == "env") or (
            parent.type == "subscript_expression" and _text(parent.parent).startswith("delete ")
        ):
            continue
        else:
            return False
    return definitions == 1


def _checked_env(args: list[Any], nodes: list[Any], edits: dict[Any, str], forwarding: bool = False) -> bool:
    if len(args) == 2:
        return True
    if len(args) != 3 or args[2].type != "object":
        return False
    for pair in args[2].named_children:
        if pair.type != "pair" or pair.named_children[0].type != "property_identifier":
            return False
        key, value = pair.named_children
        if _text(key) not in {"env", "cwd", "stdio", "encoding", "maxBuffer", "timeout", "input", "killSignal"}:
            return False
        if (
            _text(key) == "env"
            and not (forwarding and _text(value) == "options.env")
            and not _inherited_environment(value, nodes, edits)
        ):
            return False
    return True


def _forwarded(call: Any, args: list[Any], nodes: list[Any], edits: dict[Any, str], exports: list[int]) -> bool:
    if any(n.type != "identifier" for n in args[:2]):
        return False
    parent = call.parent
    while parent and not (
        parent.type == "variable_declarator"
        and len(parent.named_children) == 2
        and parent.named_children[1].type == "arrow_function"
    ):
        parent = parent.parent
    if not parent or parent.parent.parent.type == "export_statement" or not _text(parent.parent).startswith("const "):
        return False
    name, value = parent.named_children
    if value.type != "arrow_function" or value.named_children[0].type != "formal_parameters":
        return False
    parameters = value.named_children[0].named_children
    if len(parameters) < 2:
        return False
    if not _checked_env(args, nodes, edits, forwarding=True):
        return False
    if len(args) == 3 and any(_text(pair.named_children[-1]) == "options.env" for pair in args[2].named_children):
        if len(parameters) != 3 or _text(parameters[2]) != "options":
            return False
        for node in _walk(value):
            if node.type not in _REFERENCES or _text(node) != "options" or node == parameters[2]:
                continue
            attr = node.parent
            if attr.type != "member_expression":
                return False
            if _text(attr) == "options.input" and attr.parent.type == "arguments":
                continue
            if attr.parent not in args[2].named_children or _text(attr) not in {"options.cwd", "options.env"}:
                return False
    for parameter, argument in zip(parameters[:2], args[:2], strict=True):
        if parameter.type != "identifier" or _text(parameter) != _text(argument):
            return False
        refs = {n for n in _walk(value) if n.type in _REFERENCES and _text(n) == _text(parameter)}
        if refs != {parameter, argument}:
            return False
    uses = [
        n
        for n in nodes
        if n.type in {"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}
        and _text(n) == _text(name)
        and n != name
    ]
    if not (
        0 < len(uses) <= 16
        and all(
            n.parent.type == "call_expression"
            and n.parent.named_children[0] == n
            and _checked_env(n.parent.named_children[-1].named_children, nodes, edits)
            and _fixed_args(n.parent.named_children[-1].named_children, nodes, exports)
            for n in uses
        )
    ):
        return False
    for ref in uses:
        edits[ref] = "invoke"
    return True


def _console_log_statement(node: Any) -> bool:
    if node is None or node.type != "expression_statement" or len(node.named_children) != 1:
        return False
    call = node.named_children[0]
    return call.type == "call_expression" and _text(call.named_children[0]) == "console.log"


def _log_only_length(member: Any) -> bool:
    condition = member.parent
    if condition.type != "parenthesized_expression" or condition.named_children != [member]:
        return False
    check = condition.parent
    return (
        check.type == "if_statement"
        and check.child_by_field_name("condition") == condition
        and check.child_by_field_name("alternative") is None
        and _console_log_statement(check.child_by_field_name("consequence"))
    )


def _filename_filter(regex: Any, nodes: list[Any]) -> bool:
    # Limit confirmation to a single predicate use. A positive match can also
    # select credentials, so keep arbitrary branches and escaping results visible.
    for node in nodes:
        if node.type in _REFERENCES and _text(node) == "console":
            member = node.parent
            if (
                node.type != "identifier"
                or member.type != "member_expression"
                or _text(member) != "console.log"
                or member.parent.type != "call_expression"
                or member.parent.child_by_field_name("function") != member
            ):
                return False
    name = regex.parent.named_children[0]
    if name.type != "identifier" or len(_text(name)) > 80 or not _text(regex.parent.parent).startswith("const "):
        return False
    uses = [
        n
        for n in nodes
        if n.type in {"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}
        and _text(n) == _text(name)
        and n != name
    ]
    if len(uses) != 1:
        return False
    test = uses[0].parent
    if (
        test.type != "member_expression"
        or _text(test) != _text(name) + ".test"
        or test.parent.type != "call_expression"
    ):
        return False
    predicate = test.parent
    if (
        predicate.parent.type == "binary_expression"
        and predicate.parent.named_children[0] == predicate
        and "||" in [c.type for c in predicate.parent.children]
    ):
        predicate = predicate.parent
    arrow = predicate.parent
    if (
        arrow.type != "arrow_function"
        or arrow.parent.type != "arguments"
        or arrow.parent.parent.type != "call_expression"
    ):
        return False
    call = arrow.parent.parent
    method = call.named_children[0]
    if method.type != "member_expression" or method.named_children[0].type != "array":
        return False
    if not all(n.type == "string" for n in method.named_children[0].named_children):
        return False
    if not _text(method).endswith(".filter") or call.parent.type != "variable_declarator":
        return False
    result = call.parent.named_children[0]
    if result.type != "identifier" or not _text(call.parent.parent).startswith("const "):
        return False
    refs = [
        n
        for n in nodes
        if n.type in {"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}
        and _text(n) == _text(result)
        and n != result
    ]
    for ref in refs:
        member = ref.parent
        if member.type != "member_expression":
            return False
        if _text(member) == _text(result) + ".length":
            if not _log_only_length(member):
                return False
            continue
        if _text(member) != _text(result) + ".join" or member.parent.type != "call_expression":
            return False
        template = member.parent.parent
        if (
            template.type != "template_substitution"
            or template.parent.parent.type != "arguments"
            or not _console_log_statement(template.parent.parent.parent.parent)
        ):
            return False
    return bool(refs)


def javascript_evidence(content: str) -> ProcessEvidence:
    exports: list[int] = []
    ts = import_module("tree_sitter")
    language = import_module("tree_sitter_javascript").language()
    source = content.encode()
    root = ts.Parser(ts.Language(language)).parse(source).root_node
    if root.has_error:
        return ProcessEvidence()
    nodes = _walk(root)
    if sum(n.type == "regex" for n in nodes) > 64:
        return ProcessEvidence()
    imports = [
        n
        for n in root.named_children
        if n.type == "import_statement" and _text(n.named_children[-1])[1:-1] in {"child_process", "node:child_process"}
    ]
    if len(imports) != 1:
        return ProcessEvidence()
    specs = [n for n in _walk(imports[0]) if n.type == "import_specifier"]
    names = {_text(n) for n in specs}
    if (
        len(specs) != len(names)
        or any(n.type == "identifier" and n.parent.type != "import_specifier" for n in _walk(imports[0]))
        or not names
        or not names <= {"spawn", "spawnSync"}
    ):
        return ProcessEvidence()
    lines = {imports[0].start_point[0] + 1}
    calls = 0
    edits: dict[Any, str] = {}
    for node in nodes:
        # Static argument evidence requires ordinary module bindings. Do not
        # assume built-ins survived side effects from another module or access
        # to the global object, including via a computed property or alias.
        if node.type in {"this", "import", "with_statement"}:
            return ProcessEvidence()
        if node.type == "import_statement" and _text(node.named_children[-1])[1:-1] not in {
            "node:child_process",
            "child_process",
            "node:fs",
            "node:path",
            "node:os",
        }:
            return ProcessEvidence()
        if node.type not in {
            "property_identifier",
            "identifier",
            "shorthand_property_identifier",
            "shorthand_property_identifier_pattern",
        }:
            continue
        # A finding identifies a line, not a particular call. A checked spawn
        # cannot account for another process API on that line. Keep process
        # access direct so aliases and computed module loaders cannot escape.
        if node.type in _REFERENCES and _text(node) == "process":
            member = node.parent
            if (
                member.type != "member_expression"
                or member.child_by_field_name("object") != node
                or _text(member)
                not in {
                    "process.argv",
                    "process.env",
                    "process.exit",
                    "process.exitCode",
                    "process.getuid",
                    "process.on",
                    "process.platform",
                    "process.removeListener",
                }
            ):
                return ProcessEvidence()
        if node.type == "property_identifier" and _text(node) in {
            "exec",
            "execSync",
            "execFile",
            "execFileSync",
            "fork",
            "spawn",
            "spawnSync",
        }:
            return ProcessEvidence()
        if "\\" in _text(node) or _text(node) in {
            "globalThis",
            "global",
            "window",
            "self",
            "Function",
            "eval",
            "require",
            "constructor",
            "__proto__",
            "prototype",
            "getBuiltinModule",
            "mainModule",
        }:
            return ProcessEvidence()
        if node.type != "property_identifier":
            if _text(node) in names and node.type != "identifier":
                return ProcessEvidence()
            if _text(node) in {"String", "Set"}:
                parent = node.parent
                if _text(node) == "Set":
                    if parent.type != "new_expression" or parent.named_children[0] != node:
                        return ProcessEvidence()
                    continue
                if (
                    parent.type == "member_expression"
                    and _text(parent) == "String.raw"
                    and parent.parent.type == "call_expression"
                    and parent.parent.named_children[0] == parent
                ):
                    continue
                if parent.type != "call_expression" or parent.named_children[0] != node:
                    return ProcessEvidence()
    for n in nodes:
        if n.type == "identifier" and _text(n) in names and n.parent.type != "import_specifier":
            call = n.parent
            if call.type != "call_expression" or call.named_children[0] != n or calls >= 16:
                return ProcessEvidence()
            args = call.named_children[-1].named_children
            if len(args) not in (2, 3):
                return ProcessEvidence()
            if not (
                (_checked_env(args, nodes, edits) and _fixed_args(args, nodes, exports))
                or _forwarded(call, args, nodes, edits, exports)
            ):
                return ProcessEvidence()
            if len(args) == 3:
                for pair in args[2].named_children:
                    if _text(pair) == "env: options.env":
                        edits[pair] = "env: childEnvironment"
            lines.add(n.start_point[0] + 1)
            calls += 1
        if n.type == "regex" and n.parent.type == "variable_declarator" and _filename_filter(n, nodes):
            edits[n] = "/filter/"
        if n.type == "call_expression" and _text(n.named_children[0]) == "setTimeout":
            params = n.named_children[-1].named_children
            if params and params[0].type == "arrow_function":
                edits[n.named_children[0]] = "timer"
        if (
            n.type == "member_expression"
            and n.end_byte - n.start_byte < 32
            and (_text(n) in {"process.env.PATH", "process.env.PATHEXT"} and n.parent.type == "binary_expression")
        ):
            edits[n] = "searchPath"
    if not calls:
        return ProcessEvidence()
    # Every reference must be a checked child option or a deletion.
    environments = {_text(ref) for ref in edits if ref.type == "identifier" and _text(ref) == edits[ref]}
    for n in nodes:
        if n.type != "identifier" or _text(n) not in environments:
            continue
        if n.parent.type == "pair" and n not in edits:
            return ProcessEvidence()
        if n.parent.type == "variable_declarator":
            edits[n.parent.named_children[-1]] = "{ ...environment }"
    # Edit only the parsed spans. Identical text in strings and unrelated expressions stays visible.
    chunks: list[bytes] = []
    offset = 0
    for node in sorted(edits, key=lambda item: item.start_byte):
        if node.start_byte < offset:
            return ProcessEvidence()
        chunks.extend((source[offset : node.start_byte], edits[node].encode()))
        offset = node.end_byte
    chunks.append(source[offset:])
    return ProcessEvidence(
        lines,
        b"".join(chunks).decode().removeprefix("#!/usr/bin/env node\n"),
        exports[0] if len(exports) == 1 else None,
    )
