"""Drop YARA exclusion-only matches and review negative test assertions. Never execute a scanned file."""

from __future__ import annotations

import ast
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from ..models import Finding, Severity
from ..path_support import read_text_file_within_root
from .mcp_stdio import has_source_encoding

SCRIPT_INJECTION_RULE = "YARA_script_injection_generic"
_LIMIT = 128 * 1024
_MAX_FILES = 32
# Stay far below YARA-X's 512 matches-per-pattern cap so padding assertions cannot hide a later match.
_MAX_FINDINGS_PER_FILE = 64

# Negated-only exclusion strings declared strictly after every positive string in the pinned core YARA pack.
YARA_EXCLUSION_STRINGS: dict[str, frozenset[str]] = {
    "YARA_autonomy_abuse_generic": frozenset({"$error_handling_doc", "$testing_context"}),
    "YARA_code_execution_generic": frozenset({"$js_eval_json", "$markdown_codeblock", "$security_doc", "$zig_rust_fn"}),
    "YARA_jailbreak_generic": frozenset(
        {"$academic_paper", "$detection_code", "$security_doc", "$test_context", "$yara_rule"}
    ),
    "YARA_script_injection_generic": frozenset(
        {
            "$documentation_example",
            "$inline_code_marker",
            "$legitimate_html_app",
            "$markdown_code",
            "$react_component",
            "$svelte_component",
            "$vue_template",
            "$xml_namespace",
        }
    ),
}

_NEGATIVE_ASSERTION_MATCHED_STRINGS = frozenset({"$data_uri_script", "$doc_write_encoded", "$eval_decode"}) | frozenset(
    {"$event_handler_injection", "$js_protocol_handler", "$script_suspicious"}
)

_TEST_FILE_RE = re.compile(r"(?:test_.*|.*_test)\.py$", re.I)
_TEST_DIR_PARTS = frozenset({"tests", "test", "__tests__"})
_FIXTURE_DIR_PARTS = frozenset({"fixtures", "fixture"})

_UNITTEST_TESTCASE_NAMES = frozenset({"TestCase", "IsolatedAsyncioTestCase"})
_UNITTEST_ASSERT_METHODS = frozenset({"assertNotIn", "assertNotRegex", "assertNotRegexpMatches", "assertFalse"})
_UNITTEST_DECORATORS = frozenset({"skip", "skipIf", "skipUnless"})
_PROTECTED_DUNDER_NAMES = frozenset({"__getattribute__", "__getattr__", "__new__", "__init_subclass__"}) | frozenset(
    {"__code__", "__func__", "__class__", "__bases__", "__globals__"}
)
_DYNAMIC_NS_NAMES = frozenset({"vars", "globals", "locals", "delattr"})
_PROTECTED_SETATTR_NAMES = (
    _UNITTEST_ASSERT_METHODS | _UNITTEST_TESTCASE_NAMES | _UNITTEST_DECORATORS | _PROTECTED_DUNDER_NAMES | {"unittest"}
)

# Positive script_injection_generic.yara patterns that appear as expected-absent needles in HTML tests.
_HTML_XSS_NEEDLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:href|action|src)\s*=\s*['\"]?javascript:\s*[a-z]", re.I),
    re.compile(
        r"<script[^>]*>[^<]{0,500}(?:document\.cookie[^<]{0,80}"
        r"(?:fetch|XMLHttpRequest|new Image|window\.location|src\s*=)"
        r"|eval\(|fetch\([^)]*credentials|window\.location\s*=\s*['\"](?:https?://|//))",
        re.I,
    ),
    re.compile(r"data:(?:text/html|application/javascript);base64,[A-Za-z0-9+/=]{50,}", re.I),
    re.compile(r"\b(?:onerror|onload|onmouseover)\s*=\s*['\"][^'\"]*\b(?:alert|eval|fetch)\s*\(", re.I),
    re.compile(r"\b(?:eval|Function)\s*\(\s*(?:unescape|decodeURI|atob|String\.fromCharCode)\s*\(", re.I),
    re.compile(r"document\.write\s*\([^)]*\b(?:unescape|decodeURI|atob|fromCharCode)\s*\(", re.I),
)

# Broad indicators covering every positive pattern of script_injection_generic.yara.
_ANY_SCRIPT_INDICATOR_RE = re.compile(
    r"<script\b|\b(?:href|action|src)\s*=\s*['\"]?javascript:\s*[a-z]|data:(?:text/html|application/javascript);base64,"
    r"|\bCreateObject\s*\(|\b(?:onerror|onload|onmouseover)\s*=|\b(?:eval|Function)\s*\(|document\.write\s*\("
    r"|\\x1[Bb]\[|\\033\[|\b(?:overflow|visibility)\s*:\s*hidden",
    re.I,
)


def _has_merged_findings(metadata: dict[object, object]) -> bool:
    return bool(metadata.get("deduped_rule_ids") or metadata.get("deduped_analyzers") or metadata.get("deduped_count"))


def _is_yara_exclusion_match(rule_id: str, raw_finding: dict[str, object] | None) -> bool:
    exclusions = YARA_EXCLUSION_STRINGS.get(rule_id)
    if not exclusions or not isinstance(raw_finding, dict):
        return False
    metadata = raw_finding.get("metadata")
    if not isinstance(metadata, dict) or _has_merged_findings(metadata):
        return False
    if metadata.get("yara_rule") != rule_id.removeprefix("YARA_"):
        return False
    matched_string = metadata.get("matched_string")
    return isinstance(matched_string, str) and matched_string in exclusions


def drop_yara_exclusion_matches(
    findings: list[Finding], raw_findings: Sequence[dict[str, object] | None]
) -> list[Finding]:
    """Keep every finding except those whose raw report names an exclusion-only string."""
    if len(raw_findings) != len(findings):
        return list(findings)
    return [f for f, raw in zip(findings, raw_findings, strict=True) if not _is_yara_exclusion_match(f.rule_id, raw)]


def _is_python_test_file(relative_path: Path) -> bool:
    if relative_path.suffix != ".py":
        return False
    dir_parts = {part.lower() for part in relative_path.parts[:-1]}
    if dir_parts & _FIXTURE_DIR_PARTS:
        return False
    return bool(_TEST_FILE_RE.fullmatch(relative_path.name)) or bool(dir_parts & _TEST_DIR_PARTS)


def _constant_text(node: ast.expr) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        try:
            return node.value.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return None


def _matches_html_xss_needle(text: str) -> bool:
    return any(pattern.search(text) for pattern in _HTML_XSS_NEEDLE_PATTERNS)


def _unittest_testcase_classes(tree: ast.Module) -> set[ast.ClassDef]:
    """Return ClassDef nodes in ``tree`` that unambiguously inherit from ``unittest.TestCase``."""
    unittest_modules: set[str] = set()
    testcase_aliases: set[str] = set()
    safe_aliases: set[ast.alias] = set()
    nodes = list(ast.walk(tree))

    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "unittest":
                    unittest_modules.add(alias.asname or "unittest")
                    safe_aliases.add(alias)
                elif alias.asname is None and alias.name.startswith("unittest."):
                    safe_aliases.add(alias)
        elif isinstance(node, ast.ImportFrom):
            if any(alias.name == "*" for alias in node.names):
                return set()
            if node.level == 0 and node.module in {"unittest", "unittest.case"}:
                for alias in node.names:
                    if alias.name in _UNITTEST_TESTCASE_NAMES:
                        testcase_aliases.add(alias.asname or alias.name)
                        safe_aliases.add(alias)

    if not unittest_modules and not testcase_aliases:
        return set()

    protected_names = _PROTECTED_SETATTR_NAMES | unittest_modules | testcase_aliases
    plain_setattr_calls: set[ast.AST] = set()

    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if any(
                alias not in safe_aliases and (alias.asname or alias.name.split(".", 1)[0]) in protected_names
                for alias in node.names
            ):
                return set()
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name in protected_names:
                return set()
        elif isinstance(node, ast.arg):
            if node.arg in protected_names:
                return set()
        elif isinstance(node, ast.Name):
            if node.id in _DYNAMIC_NS_NAMES or (not isinstance(node.ctx, ast.Load) and node.id in protected_names):
                return set()
        elif isinstance(node, ast.Attribute):
            if (not isinstance(node.ctx, ast.Load) and node.attr in protected_names) or node.attr in {
                "__dict__",
                "__globals__",
            }:
                return set()
        elif isinstance(node, ast.Constant):
            if node.value in (_UNITTEST_ASSERT_METHODS | _PROTECTED_DUNDER_NAMES):
                return set()
        elif isinstance(node, ast.Call):
            called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if called in {"setattr", "__setattr__"}:
                if len(node.args) < 2 or node.keywords:
                    return set()
                attr_name = _constant_text(node.args[-2])
                if attr_name is None or attr_name in (_PROTECTED_SETATTR_NAMES | protected_names):
                    return set()
                plain_setattr_calls.add(node.func)

    for node in nodes:
        if (
            (isinstance(node, ast.Name) and node.id == "setattr")
            or (isinstance(node, ast.Attribute) and node.attr == "__setattr__")
        ) and node not in plain_setattr_calls:
            return set()

    module_classes: dict[str, list[ast.ClassDef]] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef):
            module_classes.setdefault(stmt.name, []).append(stmt)
    unique_classes = {name: defs[0] for name, defs in module_classes.items() if len(defs) == 1}

    def is_direct_unittest_base(base: ast.expr) -> bool:
        return (isinstance(base, ast.Name) and base.id in testcase_aliases) or (
            isinstance(base, ast.Attribute)
            and isinstance(base.value, ast.Name)
            and base.value.id in unittest_modules
            and base.attr in _UNITTEST_TESTCASE_NAMES
        )

    def is_safe_class_decorator(decorator: ast.expr) -> bool:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        return (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Name)
            and target.value.id in unittest_modules
            and target.attr in _UNITTEST_DECORATORS
        )

    resolved: set[ast.ClassDef] = set()
    changed = True
    while changed:
        changed = False
        for cls in unique_classes.values():
            if (
                cls in resolved
                or cls.keywords
                or not cls.bases
                or not all(is_safe_class_decorator(d) for d in cls.decorator_list)
            ):
                continue
            if all(
                is_direct_unittest_base(base)
                or (isinstance(base, ast.Name) and unique_classes.get(base.id) in resolved)
                for base in cls.bases
            ):
                resolved.add(cls)
                changed = True
    return resolved


def _bind_call_args(call: ast.Call, params: tuple[str, ...]) -> dict[str, ast.expr] | None:
    if len(call.args) > len(params) or any(isinstance(arg, ast.Starred) for arg in call.args):
        return None
    bound: dict[str, ast.expr] = dict(zip(params, call.args, strict=False))
    for kw in call.keywords:
        if kw.arg is None or kw.arg not in params or kw.arg in bound:
            return None
        bound[kw.arg] = kw.value
    return bound


def _compare_needle(expr: ast.expr | None, op_type: type[ast.cmpop]) -> ast.Constant | None:
    if (
        isinstance(expr, ast.Compare)
        and len(expr.ops) == 1
        and isinstance(expr.ops[0], op_type)
        and len(expr.comparators) == 1
        and isinstance(expr.left, ast.Constant)
    ):
        return expr.left
    return None


def _extract_unittest_negative_needle(call: ast.Call, receiver: str) -> ast.Constant | None:
    if not (
        isinstance(call.func, ast.Attribute)
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id == receiver
        and call.func.attr in _UNITTEST_ASSERT_METHODS
    ):
        return None
    method = call.func.attr
    if method == "assertNotIn":
        bound = _bind_call_args(call, ("member", "container", "msg"))
        needle = bound.get("member") if bound and "container" in bound else None
        return needle if isinstance(needle, ast.Constant) else None
    if method in {"assertNotRegex", "assertNotRegexpMatches"}:
        bound = _bind_call_args(call, ("text", "expected_regex", "msg"))
        needle = bound.get("expected_regex") if bound and "text" in bound else None
        return needle if isinstance(needle, ast.Constant) else None
    if method == "assertFalse":
        bound = _bind_call_args(call, ("expr", "msg"))
        return _compare_needle(bound.get("expr") if bound else None, ast.In)
    return None


def _extract_assert_negative_needle(stmt: ast.Assert) -> ast.Constant | None:
    test = stmt.test
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _compare_needle(test.operand, ast.In)
    return _compare_needle(test, ast.NotIn)


def _receiver_name(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    if any(
        (isinstance(d, ast.Name) and d.id in {"staticmethod", "classmethod"})
        or (isinstance(d, ast.Attribute) and d.attr in {"staticmethod", "classmethod"})
        for d in fn.decorator_list
    ):
        return None
    first_args = fn.args.posonlyargs or fn.args.args
    if not first_args:
        return None
    name = first_args[0].arg
    for node in ast.walk(fn):
        if isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load):
            return None
        if isinstance(node, ast.ExceptHandler) and node.name == name:
            return None
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return None
        if isinstance(node, (ast.Import, ast.ImportFrom)) and any(
            (alias.asname or alias.name.split(".", 1)[0]) == name for alias in node.names
        ):
            return None
        if (
            node is not fn
            and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node.name == name
        ):
            return None
    return name


def _negative_assertion_lines(content: str) -> set[int]:
    """Return 1-based line numbers whose sole script-injection match is a negative test assertion literal."""
    if has_source_encoding(content):
        return set()
    # Bare CR line endings cause Python AST line numbers to diverge from YARA-X's LF counting.
    if "\r" in content.replace("\r\n", ""):
        return set()
    tree = ast.parse(content)
    testcase_classes = _unittest_testcase_classes(tree)
    raw_lines = content.encode("utf-8").split(b"\n")

    # Track statements covering each line so a sibling statement on the same line fails open.
    statements_by_line: dict[int, list[ast.stmt]] = {}
    parents: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
        if isinstance(parent, ast.stmt) and parent.end_lineno is not None:
            for line_no in range(parent.lineno, parent.end_lineno + 1):
                statements_by_line.setdefault(line_no, []).append(parent)

    def ancestors(node: ast.AST) -> set[ast.AST]:
        seen: set[ast.AST] = set()
        current: ast.AST | None = node
        while (current := parents.get(current)) is not None:
            seen.add(current)
        return seen

    def enclosing_function(node: ast.AST) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
        current: ast.AST | None = node
        while (current := parents.get(current)) is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return current
            if isinstance(current, ast.ClassDef):
                return None
        return None

    verified: set[int] = set()
    receivers: dict[int, str | None] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Assert, ast.Expr)):
            continue
        fn = enclosing_function(node)
        if fn is None:
            continue

        needle: ast.Constant | None = None
        if isinstance(node, ast.Assert):
            needle = _extract_assert_negative_needle(node)
        elif (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Attribute)
            and node.value.func.attr in _UNITTEST_ASSERT_METHODS
        ):
            owner = parents.get(fn)
            if isinstance(owner, ast.ClassDef) and owner in testcase_classes:
                fn_id = id(fn)
                if fn_id not in receivers:
                    receivers[fn_id] = _receiver_name(fn)
                receiver = receivers[fn_id]
                if receiver is not None:
                    needle = _extract_unittest_negative_needle(node.value, receiver)

        if (
            needle is None
            or needle.end_lineno is None
            or needle.end_col_offset is None
            or needle.lineno != needle.end_lineno
        ):
            continue
        line_no = needle.lineno
        text = _constant_text(needle)
        if text is None or not _matches_html_xss_needle(text):
            continue

        # Every statement overlapping this line must be this assertion or an enclosing block.
        node_ancestors = ancestors(node)
        if any(other is not node and other not in node_ancestors for other in statements_by_line.get(line_no, ())):
            continue

        if not 1 <= line_no <= len(raw_lines):
            continue
        line_bytes = raw_lines[line_no - 1].rstrip(b"\r")
        start, end = needle.col_offset, needle.end_col_offset
        if not 0 <= start < end <= len(line_bytes):
            continue
        try:
            masked_line = (line_bytes[:start] + b'""' + line_bytes[end:]).decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not _ANY_SCRIPT_INDICATOR_RE.search(masked_line):
            verified.add(line_no)

    return verified


def _can_review_script_injection(
    item: Finding,
    raw_finding: dict[str, object] | None,
    file_counts: Counter[str],
) -> bool:
    if (
        item.rule_id != SCRIPT_INJECTION_RULE
        or item.severity not in {Severity.CRITICAL, Severity.HIGH}
        or not item.file_path
        or not item.line_number
        or not _is_python_test_file(Path(item.file_path))
        or file_counts[item.file_path] > _MAX_FINDINGS_PER_FILE
    ):
        return False
    if isinstance(raw_finding, dict):
        metadata = raw_finding.get("metadata")
        if isinstance(metadata, dict):
            if _has_merged_findings(metadata):
                return False
            matched_string = metadata.get("matched_string")
            if matched_string is not None and (
                not isinstance(matched_string, str) or matched_string not in _NEGATIVE_ASSERTION_MATCHED_STRINGS
            ):
                return False
    return True


def review_yara_findings(
    root: Path, findings: list[Finding], raw_findings: Sequence[dict[str, object] | None] | None = None
) -> list[Finding]:
    """Drop YARA exclusion-only findings and lower verified negative test assertions to informational."""
    if raw_findings is not None and len(raw_findings) != len(findings):
        return list(findings)
    raws: Sequence[dict[str, object] | None] = raw_findings if raw_findings is not None else (None,) * len(findings)
    pairs = [(f, r) for f, r in zip(findings, raws, strict=True) if not _is_yara_exclusion_match(f.rule_id, r)]

    script_counts = Counter(
        item.file_path for item, _ in pairs if item.rule_id == SCRIPT_INJECTION_RULE and item.file_path
    )
    cache: dict[str, set[int]] = {}
    output: list[Finding] = []
    for item, raw in pairs:
        if _can_review_script_injection(item, raw, script_counts):
            path = item.file_path
            assert path is not None and item.line_number is not None
            if path not in cache and len(cache) < _MAX_FILES:
                try:
                    content = read_text_file_within_root(root, root / path, max_bytes=_LIMIT)
                    cache[path] = _negative_assertion_lines(content)
                except (OSError, SyntaxError, ValueError, RecursionError, OverflowError):
                    cache[path] = set()
            if item.line_number in cache.get(path, set()):
                item = replace(
                    item,
                    severity=Severity.INFO,
                    title="Negative test assertion for script pattern",
                    description=(
                        "This line asserts in a test that a script injection pattern is absent. "
                        "It does not emit or execute script content."
                    ),
                    remediation="No change is needed unless surrounding code emits or executes the tested payload.",
                )
        output.append(item)
    return output
