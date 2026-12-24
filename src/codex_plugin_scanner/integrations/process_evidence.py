"""Bounded source checks for ambiguous process signatures. Never execute a scanned file."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field, replace
from pathlib import Path

from ..models import Finding, FindingReviewGap, Severity
from ..path_support import read_text_file_within_root
from .mcp_stdio import has_source_encoding
from .process_package import standalone_script

PROCESS_RULES = {
    ".py": "COMMAND_INJECTION_OS_SYSTEM",
    ".js": "COMMAND_INJECTION_JS_CHILD_PROCESS",
    ".mjs": "COMMAND_INJECTION_JS_CHILD_PROCESS",
}
LIMIT = 128 * 1024


_GIT_REVIEW_GUIDANCE = {
    FindingReviewGap.GIT_CALLERS: (
        "Check who supplies Git arguments",
        "The scanner could not verify every caller that can supply additional arguments.",
        "Trace calls and imports of this helper across the package. Limit the Git subcommands and options it accepts.",
    ),
    FindingReviewGap.GIT_BINDINGS: (
        "Check bindings around the Git launch",
        "The scanner could not verify the surrounding Python bindings.",
        "Review imports, assignments and calls that can change the launch or its arguments.",
    ),
    FindingReviewGap.GIT_ENVIRONMENT: (
        "Check the Git child environment",
        "The scanner could not verify the environment passed to this Git process.",
        "Trace the values supplied to env, including executable lookup and Git configuration variables.",
    ),
}


@dataclass
class ProcessEvidence:
    lines: set[int] = field(default_factory=set)
    masked: str = ""
    export_line: int | None = None
    git_review_gaps: dict[int, FindingReviewGap] = field(default_factory=dict)


def _git_arguments(args: ast.expr) -> bool:
    if not isinstance(args, ast.List) or not args.elts:
        return False
    words = [arg.value if isinstance(arg, ast.Constant) else None for arg in args.elts]
    if words in (["rev-parse", "--git-dir"], ["status", "--short"], ["status"]):
        return True
    return words[:-1] in (
        ["ls-files", "--error-unmatch", "--"],
        ["check-ignore", "--no-index", "--quiet", "--"],
    ) and isinstance(args.elts[-1], (ast.Name, ast.Constant))


def _git_process(call: ast.Call, nodes: list[ast.AST]) -> bool:
    if len(call.args) != 1 or any(
        k.arg not in {"env", "stdout", "stderr", "timeout", "check", "text", "capture_output"} for k in call.keywords
    ):
        return False
    args = call.args[0]
    if (
        isinstance(args, ast.List)
        and args.elts
        and isinstance(args.elts[0], ast.Constant)
        and args.elts[0].value == "git"
    ):
        return _git_arguments(ast.List(elts=args.elts[1:]))
    if not (
        isinstance(args, ast.BinOp)
        and isinstance(args.op, ast.Add)
        and isinstance(args.left, ast.List)
        and len(args.left.elts) == 3
        and isinstance(args.right, ast.Name)
    ):
        return False
    program, flag, root = args.left.elts
    if (
        not isinstance(program, ast.Constant)
        or program.value != "git"
        or not isinstance(flag, ast.Constant)
        or flag.value != "-C"
        or not isinstance(root, ast.Name)
    ):
        return False
    wrappers = [n for n in nodes if isinstance(n, ast.FunctionDef) and call in ast.walk(n)]
    if len(wrappers) != 1:
        return False
    wrapper = wrappers[0]
    if (
        not isinstance(nodes[0], ast.Module)
        or wrapper not in nodes[0].body
        or len(wrapper.args.args) - len(wrapper.args.defaults) < 2
        or wrapper.decorator_list
        or wrapper.args.posonlyargs
        or [a.arg for a in wrapper.args.args[:2]] != [root.id, args.right.id]
    ):
        return False
    if any(isinstance(n, ast.Name) and n.id == args.right.id and n is not args.right for n in ast.walk(wrapper)):
        return False
    calls = [n for n in nodes if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == wrapper.name]
    refs = [n for n in nodes if isinstance(n, ast.Name) and n.id == wrapper.name]
    return (
        bool(calls)
        and len(refs) == len(calls)
        and all(
            len(n.args) >= 2 and not any(isinstance(a, ast.Starred) for a in n.args) and _git_arguments(n.args[1])
            for n in calls
        )
    )


def _shadowed(name: str, nodes: list[ast.AST]) -> bool:
    for node in nodes:
        if isinstance(node, ast.arg) and node.arg == name:
            return True
        if (
            isinstance(
                node,
                (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar),
            )
            and node.name == name
        ):
            return True
        if isinstance(node, ast.MatchMapping) and node.rest == name:
            return True
        if isinstance(node, ast.ImportFrom) and any((a.asname or a.name) in {name, "*"} for a in node.names):
            return True
        if isinstance(node, ast.Import) and any(
            a.asname == name or (a.name == name and name not in {"os", "subprocess"}) for a in node.names
        ):
            return True
    return False


def mask_python_spans(content: str, edits: dict[ast.expr, str]) -> str:
    # AST columns are UTF-8 byte offsets, including when earlier text is multibyte.
    data = content.encode()
    starts = [0]
    for line in data.split(b"\n"):
        starts.append(starts[-1] + len(line) + 1)
    pieces: list[bytes] = []
    offset = 0
    for node in sorted(edits, key=lambda n: (n.lineno, n.col_offset)):
        if node.end_lineno is None or node.end_col_offset is None:
            return content
        start = starts[node.lineno - 1] + node.col_offset
        if start < offset:
            return content
        pieces.extend((data[offset:start], edits[node].encode()))
        offset = starts[node.end_lineno - 1] + node.end_col_offset
    pieces.append(data[offset:])
    return b"".join(pieces).decode()


def _inherited_env(
    call: ast.Call,
    value: ast.expr,
    nodes: list[ast.AST],
    filters: set[ast.DictComp],
    edits: dict[ast.expr, str],
) -> bool:
    if not isinstance(value, ast.Dict) or len(value.keys) != 2 or value.keys[0] is not None:
        return False
    base, locale = value.values
    key = value.keys[1]
    if not (
        isinstance(key, ast.Constant)
        and key.value == "LC_ALL"
        and isinstance(locale, ast.Constant)
        and locale.value == "C"
        and isinstance(base, ast.Name)
    ):
        return False
    refs = [node for node in nodes if isinstance(node, ast.Name) and node.id == base.id and node is not base]
    if len(refs) != 1 or _shadowed(base.id, nodes):
        return False
    for scope in nodes:
        if not isinstance(scope, (ast.Module, ast.FunctionDef)):
            continue
        for assignment, statement in zip(scope.body, scope.body[1:], strict=False):
            if (
                isinstance(assignment, ast.Assign)
                and assignment.targets == refs
                and assignment.value in filters
                and isinstance(statement, (ast.Expr, ast.Return, ast.Assign))
                and statement.value is call
            ):
                edits[assignment.value] = "{}"
                return True
    return False


def _proved_process_scope(
    tree: ast.Module,
    nodes: list[ast.AST],
    calls: list[ast.Call],
    filters: set[ast.DictComp],
    edits: dict[ast.expr, str],
) -> bool:
    """Only inspect scopes whose syntax cannot replace the checked bindings."""
    wrappers = {
        fn.name
        for fn in tree.body
        if isinstance(fn, ast.FunctionDef)
        and any(isinstance(stmt, ast.Return) and stmt.value in calls for stmt in fn.body)
    }
    shapes = (
        ast.Module,
        ast.FunctionDef,
        ast.arguments,
        ast.arg,
        ast.Import,
        ast.alias,
        ast.Assign,
        ast.Return,
        ast.Expr,
        ast.Call,
        ast.Attribute,
        ast.Name,
        ast.Constant,
        ast.List,
        ast.Tuple,
        ast.Dict,
        ast.BinOp,
        ast.Add,
        ast.Subscript,
        ast.DictComp,
        ast.comprehension,
        ast.Compare,
        ast.In,
        ast.keyword,
        ast.Load,
        ast.Store,
    )
    for node in nodes:
        if not isinstance(node, shapes):
            return False
        if isinstance(node, ast.FunctionDef) and (
            node not in tree.body
            or node.decorator_list
            or node.returns is not None
            or node.args.defaults
            or any(value is not None for value in node.args.kw_defaults)
        ):
            return False
        if isinstance(node, ast.arg) and node.annotation is not None:
            return False
        if isinstance(node, ast.Import) and (
            node not in tree.body or any(a.asname or a.name not in {"os", "subprocess"} for a in node.names)
        ):
            return False
        if isinstance(node, ast.Name) and node.id in {"os", "subprocess"} and not isinstance(node.ctx, ast.Load):
            return False
        if isinstance(node, ast.Attribute) and (
            not isinstance(node.ctx, ast.Load)
            or ast.unparse(node)
            not in {
                "subprocess.run",
                "subprocess.PIPE",
                "subprocess.DEVNULL",
                "os.environ",
                "os.environ.get",
            }
        ):
            return False
        if isinstance(node, ast.Subscript) and (
            not isinstance(node.ctx, ast.Load) or ast.unparse(node.value) != "os.environ"
        ):
            return False
        if isinstance(node, ast.DictComp) and node not in filters:
            return False
        if isinstance(node, ast.Call) and not (
            node in calls
            or edits.get(node.func) == "local_setting"
            or (isinstance(node.func, ast.Name) and node.func.id in wrappers)
        ):
            return False
    return True


def _python(content: str, root: Path | None, path: Path | None) -> ProcessEvidence:
    if has_source_encoding(content):
        return ProcessEvidence()
    tree = ast.parse(content)
    nodes = list(ast.walk(tree))
    if not any(
        isinstance(n, ast.Import) and any(a.name == "subprocess" and not a.asname for a in n.names) for n in tree.body
    ):
        return ProcessEvidence()
    if _shadowed("subprocess", nodes) or _shadowed("os", nodes):
        return ProcessEvidence()
    calls = [
        n
        for n in nodes
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and isinstance(n.func.value, ast.Name)
        and n.func.value.id == "subprocess"
        and n.func.attr == "run"
    ]
    if not calls or len(calls) > 32 or not all(_git_process(n, nodes) for n in calls):
        return ProcessEvidence()
    checked = {n.value for n in nodes if isinstance(n, ast.Attribute) and n.attr in {"PIPE", "DEVNULL"}}
    checked.update(c.func.value for c in calls if isinstance(c.func, ast.Attribute))
    if any(isinstance(n, ast.Name) and n.id == "subprocess" and n not in checked for n in nodes):
        return ProcessEvidence()
    if sum(isinstance(n, ast.DictComp | ast.Call) for n in nodes) > 512:
        return ProcessEvidence()
    # Avoid attributing a second expression on the same line to a checked call.
    lines = {c.lineno for c in calls}
    if any(isinstance(n, ast.Call) and n not in calls and n.lineno in lines for n in nodes):
        return ProcessEvidence()
    forwarded = {c.lineno for c in calls if isinstance(c.args[0], ast.BinOp)}
    if forwarded and (root is None or path is None or not standalone_script(root, path, content)):
        return ProcessEvidence(git_review_gaps=dict.fromkeys(forwarded, FindingReviewGap.GIT_CALLERS))
    edits: dict[ast.expr, str] = {c.func: "subprocess.call" for c in calls}
    allowed = {"PATH", "HOME", "XDG_CONFIG_HOME", "GIT_DIR", "GIT_WORK_TREE", "GIT_CEILING_DIRECTORIES"}
    filters: set[ast.DictComp] = set()
    for n in nodes:
        if (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "get"
            and (ast.unparse(n.func) == "os.environ.get" and n.args and not n.keywords)
        ):
            key = n.args[0].value if isinstance(n.args[0], ast.Constant) else None
            if (
                isinstance(key, str)
                and (key in allowed or key.endswith(("_LOCK_FD", "_OPERATION_ID")))
                and (len(n.args) == 1 or (len(n.args) == 2 and isinstance(n.args[1], ast.Constant)))
            ):
                edits[n.func] = "local_setting"
        if isinstance(n, ast.DictComp) and len(n.generators) == 1:
            binding = n.generators[0].iter
            if not isinstance(binding, ast.Name) or _shadowed(binding.id, nodes):
                continue
            assignments = [
                a for a in nodes if isinstance(a, ast.Name) and a.id == binding.id and isinstance(a.ctx, ast.Store)
            ]
            values = [a.value for a in tree.body if isinstance(a, ast.Assign) and a.targets == assignments]
            if (
                len(values) != 1
                or not isinstance(values[0], ast.Tuple)
                or any(not isinstance(word, ast.Constant) or word.value not in allowed for word in values[0].elts)
            ):
                continue
            expected = f"{{name: os.environ[name] for name in {binding.id} if name in os.environ}}"
            if ast.unparse(n) == expected:
                filters.add(n)

    if not _proved_process_scope(tree, nodes, calls, filters, edits):
        from .process_git_utility import git_utility_scope

        if not git_utility_scope(tree, nodes, calls, filters, edits):
            return ProcessEvidence(git_review_gaps=dict.fromkeys(lines, FindingReviewGap.GIT_BINDINGS))
    unresolved_env = {
        c.lineno
        for c in calls
        for k in c.keywords
        if k.arg == "env" and not _inherited_env(c, k.value, nodes, filters, edits)
    }
    if unresolved_env:
        return ProcessEvidence(git_review_gaps=dict.fromkeys(unresolved_env, FindingReviewGap.GIT_ENVIRONMENT))
    return ProcessEvidence(lines, mask_python_spans(content, edits).removeprefix("#!/usr/bin/env python3\n"))


def process_evidence(
    content: str, suffix: str, *, root: Path | None = None, path: Path | None = None
) -> ProcessEvidence:
    if not content or len(content) > LIMIT or suffix not in PROCESS_RULES:
        return ProcessEvidence()
    try:
        if suffix == ".py":
            return _python(content, root, path)
        from .process_javascript import javascript_evidence

        return javascript_evidence(content)
    except (ImportError, AttributeError, IndexError, SyntaxError, ValueError, TypeError, RecursionError, OverflowError):
        return ProcessEvidence()


def _dictionary_lookups(content: str) -> set[int]:
    """Recognize a local requests index only when its binding is unambiguous."""
    if has_source_encoding(content):
        return set()
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        return set()
    lines: set[int] = set()
    for function in tree.body:
        if not isinstance(function, ast.FunctionDef):
            continue
        first = function.body[0]
        if not (
            isinstance(first, ast.Assign)
            and first.lineno > function.lineno
            and isinstance(first.value, ast.Dict)
            and not first.value.keys
            and len(first.targets) == 1
            and isinstance(first.targets[0], ast.Name)
            and first.targets[0].id == "requests"
        ):
            continue
        nodes = [node for statement in function.body for node in ast.walk(statement)]
        if _shadowed("requests", nodes) or any(
            isinstance(
                n,
                (
                    ast.Global,
                    ast.Nonlocal,
                    ast.Import,
                    ast.ImportFrom,
                    ast.FunctionDef,
                    ast.AsyncFunctionDef,
                    ast.Lambda,
                    ast.ClassDef,
                ),
            )
            for n in nodes
        ):
            continue
        allowed = {first.targets[0]}
        candidates = set[int]()
        for n in nodes:
            if (
                isinstance(n, ast.Subscript)
                and isinstance(n.value, ast.Name)
                and n.value.id == "requests"
                and isinstance(n.ctx, ast.Store)
            ):
                allowed.add(n.value)
            if (
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)
                and n.func.attr == "get"
                and isinstance(n.func.value, ast.Name)
                and n.func.value.id == "requests"
                and n.lineno == n.end_lineno
                and not n.keywords
                and len(n.args) in (1, 2)
                and isinstance(n.args[0], (ast.Name, ast.Constant))
                and (len(n.args) == 1 or (isinstance(n.args[1], ast.Dict) and not n.args[1].keys))
            ):
                allowed.add(n.func.value)
                candidates.add(n.lineno)
        if any(isinstance(n, ast.Name) and n.id == "requests" and n not in allowed for n in nodes):
            continue
        for n in nodes:
            if isinstance(n, ast.Call) and not (isinstance(n.func, ast.Attribute) and n.func.value in allowed):
                candidates.discard(n.lineno)
        lines.update(candidates)
    return lines


def review_processes(root: Path, findings: list[Finding]) -> list[Finding]:
    cache: dict[tuple[str, str], set[int]] = {}
    git_review_gaps: dict[tuple[str, str], dict[int, FindingReviewGap]] = {}
    output = []
    for item in findings:
        path = item.file_path
        lookup = item.rule_id == "DATA_EXFIL_NETWORK_REQUESTS" and item.severity == Severity.MEDIUM
        if (
            path
            and item.line_number
            and (
                (lookup and Path(path).suffix == ".py")
                or (item.severity == Severity.CRITICAL and item.rule_id == PROCESS_RULES.get(Path(path).suffix))
            )
        ):
            key = (path, item.rule_id)
            if key not in cache and len(cache) < 32:
                try:
                    content = read_text_file_within_root(root, root / path, max_bytes=LIMIT)
                    if lookup:
                        cache[key] = _dictionary_lookups(content)
                    else:
                        evidence = process_evidence(content, Path(path).suffix, root=root, path=root / path)
                        cache[key] = evidence.lines
                        git_review_gaps[key] = evidence.git_review_gaps
                except (OSError, ValueError):
                    cache[key] = set()
            gap = git_review_gaps.get(key, {}).get(item.line_number)
            if gap is not None:
                title, explanation, remediation = _GIT_REVIEW_GUIDANCE[gap]
                item = replace(
                    item,
                    title=title,
                    description="This line passes a list to Git without requesting a shell. "
                    f"{explanation} Review the launch for possible argument injection.",
                    remediation=remediation,
                    review_gap=gap,
                )
            elif item.line_number in cache.get(key, set()) and lookup:
                item = replace(
                    item,
                    severity=Severity.INFO,
                    title="Local dictionary lookup",
                    description="This requests.get call reads a local dictionary. It does not make an HTTP request.",
                    remediation="Review any subsequent use of the retrieved value separately.",
                )
            elif item.line_number in cache.get(key, set()):
                item = replace(
                    item,
                    severity=Severity.MEDIUM,
                    title="Review child process arguments",
                    description="This file launches a fixed program with separate arguments. "
                    "The match does not establish command injection.",
                    remediation="Review executable lookup, argument validation and the child environment.",
                )
        output.append(item)
    return output
