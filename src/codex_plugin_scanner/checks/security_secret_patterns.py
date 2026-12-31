"""Secret detectors and bounded recognition of non-secret token expressions."""

from __future__ import annotations

import ast
import bisect
import re
from dataclasses import dataclass
from pathlib import Path

from .code_syntax import code_before_tags, script_text_spans
from .security_test_values import ends_a_value


@dataclass(frozen=True, slots=True)
class SecretPattern:
    pattern: re.Pattern[str]
    kind: str = "provider"
    value_group: int = 0


# Patterns for hardcoded secrets
SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(re.compile(r"AKIA[0-9A-Z]{16}")),
    SecretPattern(re.compile(r"aws_secret_access_key\s*[=:]\s*[\"']?([A-Za-z0-9/+=]{40})", re.I), value_group=1),
    SecretPattern(
        re.compile(
            r"-----BEGIN (?P<label>(?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY)-----"
            r"[\s\S]{32,}?"
            r"-----END (?P=label)-----"
        ),
        kind="private_key",
    ),
    SecretPattern(re.compile(r"password\s*[=:]\s*[\"']([^\s\"']{8,})", re.I), kind="generic", value_group=1),
    SecretPattern(re.compile(r"secret\s*[=:]\s*[\"']([^\s\"']{8,})", re.I), kind="generic", value_group=1),
    SecretPattern(re.compile(r"token\s*[=:]\s*[\"']([^\s\"']{8,})", re.I), kind="generic", value_group=1),
    SecretPattern(re.compile(r"api_?key\s*[=:]\s*[\"']([^\s\"']{8,})", re.I), kind="generic", value_group=1),
    SecretPattern(re.compile(r"API_KEY\s*[=:]\s*[\"']([^\s\"']{8,})"), kind="generic", value_group=1),
    SecretPattern(re.compile(r"PRIVATE_KEY\s*[=:]\s*[\"']([^\s\"']{8,})"), kind="generic", value_group=1),
    SecretPattern(re.compile(r"ghp_[A-Za-z0-9]{36}")),
    SecretPattern(re.compile(r"gho_[A-Za-z0-9]{36}")),
    SecretPattern(re.compile(r"ghu_[A-Za-z0-9]{36}")),
    SecretPattern(re.compile(r"ghs_[A-Za-z0-9]{36}")),
    SecretPattern(re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    SecretPattern(re.compile(r"glpat-[A-Za-z0-9\-]{20}")),
    SecretPattern(re.compile(r"xox[bpas]-[A-Za-z0-9\-]{10,}")),
    SecretPattern(re.compile(r"xoxe-[A-Za-z0-9\-]{10,}")),
    SecretPattern(re.compile(r"xoxr-[A-Za-z0-9\-]{10,}")),
    SecretPattern(re.compile(r"xapp-[A-Za-z0-9\-]{10,}")),
    SecretPattern(re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}")),
)

DOCUMENTATION_EXTS = {".md", ".mdx", ".markdown", ".rst", ".adoc", ".asciidoc"}

# A bounded TypeScript field-name dictionary is metadata, not credential values.
# The safety invariant is that EVERY value is derivable from its key by case
# conversion (or the inverse); the type/count checks only constrain scope.
# Arbitrary uppercase strings and ordinary credential objects do not
# qualify. Compute spans once per file rather than rescanning for every match.
FIELD_NAME_MAP_RE = re.compile(
    r"(?m)^[ \t]*const [A-Za-z_$][\w$]*[ \t]*:[ \t]*Record<[^;\n{}]{1,160}>"
    r"[ \t]*=[ \t]*\{(?P<body>[^{}]{1,4096})\}[ \t]*;"
)
FIELD_NAME_ENTRY_RE = re.compile(r"""\s*([A-Za-z][A-Za-z0-9_]*)\s*:\s*(["'])([A-Za-z][A-Za-z0-9_]*)\2\s*""")
GENERATED_TOKEN_RE = re.compile(r'\$\(openssl rand -(?:hex|base64) [1-9][0-9]{0,3}\)"(?=$|[\s;])')
PIPELINE_VARIABLE_RE = re.compile(
    r"\$\((?:[A-Z]{2,24}|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[A-Z][A-Za-z]*(?:\.[A-Z][A-Za-z]*)+)\)"
)
# Another option or attribute, or the end of a tag, so nothing is added to the value.
NEXT_SETTING_RE = re.compile(
    r"[ \t]+(?:\\\r?\n[ \t]*)?(?:--[A-Za-z]|[A-Za-z_][\w.:-]{0,127}=(?!=))|[ \t]*/?>(?=\s|<|\Z)"
)
SYMBOLIC_REFERENCE_RE = re.compile(r"\$[A-Z_][A-Z0-9_]*")
KNOWN_TEMPLATE_MARKERS = frozenset({"$ARGUMENTS"})
PASSWORD_NAVIGATION_KEYS = frozenset({"ForgotPassword", "ResetPassword", "ChangePassword"})
LITERAL_END_RE = re.compile(r"[ \t]*(?=$|[;\r\n])")
TRAILING_WHITESPACE_RE = re.compile(r"\s*\Z")
SHELL_OPTION_PREFIX_RE = re.compile(
    r"[ \t]*(?:-[ \t]+)?[A-Za-z0-9_./-]+(?:[ \t]+[A-Za-z0-9_./-]+)*[ \t]+--[A-Za-z0-9_-]*"
)
SCREEN_ROUTE_MAP_RE = re.compile(r"\bscreens\s*:\s*\{(?P<body>[^{}]{1,4096})\}")
SCREEN_ROUTE_ENTRY_RE = re.compile(r"""\s*([A-Z][A-Za-z]*)\s*:\s*(["'])([a-z]+(?:-[a-z]+)*)\2\s*""")


_TOKEN_KIND = r"""(?:'[a-z]{1,24}'|"[a-z]{1,24}")"""
_TOKEN_INTERFACE = re.compile(
    r"\s*(?:export\s+)?interface\s+[A-Za-z_$][\w$]{0,127}\s*\{\s*"
    r"(?:readonly\s+)?token\s*:\s*"
    rf"{_TOKEN_KIND}(?:\s*\|\s*{_TOKEN_KIND}){{1,15}}"
    r"\s*(?:;\s*)?\}[ \t]*(?=\r?\n|\Z)"
)
_UNION_WORDS = r"(?:[a-z]{1,24}(?:[_-][a-z]{1,24}){0,4}|[A-Z]{1,24}(?:[_-][A-Z]{1,24}){0,4})"
_UNION_MEMBER = rf"""(?:'{_UNION_WORDS}'|"{_UNION_WORDS}")"""
# Only a type can follow ``type Name =`` or ``readonly name:`` when it lists words with ``|``.
_WORD_UNION = re.compile(
    r"^[ \t]*(?:(?:export[ \t]+)?type[ \t]+[A-Za-z_$][\w$]{0,127}[ \t]*="
    r"|readonly[ \t]+[A-Za-z_$][\w$]{0,127}[ \t]*\??:)"
    rf"\s*(?:\|\s*)?{_UNION_MEMBER}(?:\s*\|\s*{_UNION_MEMBER}){{1,31}}[ \t]*"
    r"(?:;|\Z|(?=\r?\n\s*(?:[}\w@/]|\Z)))",
    re.MULTILINE,
)


_STEP_TABLE = re.compile(
    r"\s*export\s+interface\s+(?P<type>[A-Za-z_]\w{0,96}Step)\s*\{\s*"
    r"readonly\s+id\s*:\s*string\s*;\s*readonly\s+docsLabel\s*:\s*string\s*;\s*"
    r"readonly\s+protocolToken\s*:\s*string\s*;\s*\}\s*"
    r"export\s+const\s+[A-Za-z_]\w{0,96}\s*=\s*\[(?P<rows>[^\]]{1,16384})\]"
    r"\s*as\s+const\s+satisfies\s+readonly\s+(?P=type)\[\]\s*;"
)
_STEP_ROW = re.compile(r"\{([^{}]{1,512})\}")
_STEP_FIELD = re.compile(r"""\s*(id|docsLabel|protocolToken)\s*:\s*(['"])([`a-zA-Z_ -]{1,82})\2\s*""")


# Public QA pipeline vocabulary verified against source blob 132a5a1fee8fc905f9559ebcb55d2b58f11b6cdc.
# Repository metadata must never be able to add trusted words to this set.
_PUBLIC_STEP_LABELS = {
    "syntax_check": "syntax_check",
    "placeholder_scan": "placeholder_scan",
    "build_check": "build_check",
    "pre_check_batch": "pre_check_batch",
    "reviewer": "reviewer",
    "security_reviewer": "security-reviewer",
    "test_engineer_verification": "testengineer-verification",
    "regression_sweep": "regression-sweep",
    "test_drift": "test-drift",
    "test_engineer_adversarial": "ADVERSARIAL TEST STEP",
    "coverage_check": "COVERAGE CHECK",
    "pre_commit_checklist": "PRE-COMMIT RULE",
}


def _documented_step_spans(relative_path: Path, content: str) -> tuple[tuple[int, int], ...]:
    """Only inspect a leading typed table of literal rows, never arbitrary source fragments."""
    if relative_path.suffix.lower() not in {".ts", ".tsx", ".mts", ".cts"}:
        return ()
    table = _STEP_TABLE.match(content)
    if not table:
        return ()
    spans = []
    cursor = table.start("rows")
    for row in _STEP_ROW.finditer(content, cursor, table.end("rows")):
        if content[cursor : row.start()].strip() != ("" if cursor == table.start("rows") else ","):
            return ()
        cursor = row.end()
        values = {}
        start = row.start(1)
        for part in row[1].rstrip().removesuffix(",").split(","):
            end = start + len(part)
            field = _STEP_FIELD.fullmatch(content, start, end)
            if not field or field[1] in values:
                return ()
            values[field[1]] = field
            start = end + 1
        if len(values) != 3:
            return ()
        token = values["protocolToken"]
        identifier = values["id"][3]
        docs = values["docsLabel"][3].replace(" ", "_").replace("-", "_")
        if docs == f"`{identifier}`" and _PUBLIC_STEP_LABELS.get(identifier) == token[3]:
            spans.append(token.span())
    return tuple(spans) if content[cursor : table.end("rows")].strip() in {"", ","} else ()


def _token_union_spans(relative_path: Path, content: str) -> tuple[tuple[int, int], ...]:
    """Only consume leading type declarations so a template string cannot qualify."""
    if relative_path.suffix.lower() not in {".ts", ".tsx", ".mts", ".cts"}:
        return ()
    spans: list[tuple[int, int]] = []
    offset = 0
    while match := _TOKEN_INTERFACE.match(content, offset):
        spans.append(match.span())
        offset = match.end()
    spans.extend(_word_union_spans(content, tags=relative_path.suffix.lower() == ".tsx"))
    return tuple(spans)


def _word_union_spans(content: str, *, tags: bool) -> list[tuple[int, int]]:
    """Find type unions of plain words in code, never in a string, template or comment."""
    unions = [match.span() for match in _WORD_UNION.finditer(content)]
    if not unions:
        return []
    if tags:
        read = code_before_tags(content)
        if read is None:
            return []
        limit, other = read
        unions = [span for span in unions if span[1] <= limit]
    else:
        spans = script_text_spans(content)
        if spans is None:
            return []
        other = spans
    starts = [start for start, _ in other]
    found = []
    for start, end in unions:
        index = bisect.bisect_right(starts, start) - 1
        if index < 0 or other[index][1] <= start:
            found.append((start, end))
    return found


def _python_symbolic_reference_spans(relative_path: Path, content: str) -> frozenset[tuple[int, int]]:
    """Prove complete Python assignment values before allowing newline termination."""
    if relative_path.suffix.lower() != ".py" or "$ARGUMENTS" not in content or len(content) > 1_048_576:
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
            and value.value in KNOWN_TEMPLATE_MARKERS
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


def _is_symbolic_reference_literal(
    relative_path: Path,
    content: str,
    match: re.Match[str],
    python_reference_spans: frozenset[tuple[int, int]] = frozenset(),
) -> bool:
    """Recognize shell expansions or a reserved template marker, never arbitrary passwords."""
    start = match.start(1)
    if start == 0 or content[start - 1] not in "\"'":
        return False
    quote = content[start - 1]
    if quote == "'" and relative_path.suffix.lower() in DOCUMENTATION_EXTS | {".sh", ".bash"}:
        return False
    end = content.find(quote, start)
    if end == -1 or match.end(1) > end or not SYMBOLIC_REFERENCE_RE.fullmatch(content, start, end):
        return False
    suffix = relative_path.suffix.lower()
    line_start = content.rfind("\n", 0, match.start()) + 1
    shell_option = SHELL_OPTION_PREFIX_RE.fullmatch(content, line_start, match.start()) is not None
    if (
        content[start:end] not in KNOWN_TEMPLATE_MARKERS
        and suffix not in {".sh", ".bash"}
        and not (suffix in DOCUMENTATION_EXTS and shell_option)
    ):
        return False
    if suffix == ".py":
        return (start - 1, end + 1) in python_reference_spans
    after = end + 1
    terminator = LITERAL_END_RE.match(content, after)
    if terminator is None:
        return False
    after = terminator.end()
    if after == len(content) or content[after] == ";":
        return True
    if TRAILING_WHITESPACE_RE.match(content, after) or (start - 1, end + 1) in python_reference_spans:
        return True
    # A documentation suffix is not a language guarantee: JavaScript examples
    # can continue after a newline. Only recognize a simple shell option here.
    if relative_path.suffix.lower() in DOCUMENTATION_EXTS | {".sh", ".bash"}:
        line_start = content.rfind("\n", 0, match.start()) + 1
        return SHELL_OPTION_PREFIX_RE.fullmatch(content, line_start, match.start()) is not None
    return False


def _screen_route_map_spans(relative_path: Path, content: str) -> tuple[tuple[int, int], ...]:
    """Exempt known password-navigation entries, never an entire credential-shaped map."""
    if relative_path.suffix.lower() not in DOCUMENTATION_EXTS | {".js", ".jsx", ".ts", ".tsx"}:
        return ()
    spans = []
    for mapping in SCREEN_ROUTE_MAP_RE.finditer(content):
        entries = mapping.group("body").strip().rstrip(",").split(",")
        if len(entries) < 2:
            continue
        for entry in entries:
            pair = SCREEN_ROUTE_ENTRY_RE.fullmatch(entry)
            if pair is None:
                break
            key, _, value = pair.groups()
            if value != re.sub(r"([a-z])([A-Z])", r"\1-\2", key).lower():
                break
        else:
            for pair in SCREEN_ROUTE_ENTRY_RE.finditer(mapping.group("body")):
                if pair.group(1) in PASSWORD_NAVIGATION_KEYS:
                    origin = mapping.start("body")
                    spans.append((origin + pair.start(), origin + pair.end()))
    return tuple(spans)


def _field_name_map_spans(relative_path: Path, content: str) -> tuple[tuple[int, int], ...]:
    """Index bounded TS field maps only when every value is case-derived from its key."""
    if relative_path.suffix.lower() not in {".ts", ".tsx"}:
        return ()
    spans = []
    for mapping in FIELD_NAME_MAP_RE.finditer(content):
        entries = mapping.group("body").strip().rstrip(",").split(",")
        if len(entries) < 2:
            continue
        for entry in entries:
            pair = FIELD_NAME_ENTRY_RE.fullmatch(entry)
            if pair is None:
                break
            key, _, value = pair.groups()
            if key[0].isupper():
                key, value = value, key
            snake_key = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).upper()
            if not re.fullmatch(r"[a-z][A-Za-z0-9]*", key) or value != snake_key:
                break
        else:
            spans.append(mapping.span("body"))
    return tuple(spans)


def is_pipeline_variable(content: str, start: int, end: int) -> bool:
    """Whether a quoted value is only a pipeline variable: ``"$(API_KEY)"`` or ``"$(System.AccessToken)"``."""
    if start < 1 or content[start - 1] not in "\"'" or content[end : end + 1] != content[start - 1]:
        return False
    if PIPELINE_VARIABLE_RE.fullmatch(content, start, end) is None:
        return False
    after = end + 1
    outer = content[after : after + 1]
    line_start = content.rfind("\n", 0, start) + 1
    # The whole setting may itself be quoted: ``'TOKEN: "$(TOKEN)"'``.
    if outer and outer in "\"'`" and content.count(outer, line_start, start - 1) % 2:
        after += 1
    return NEXT_SETTING_RE.match(content, after) is not None or ends_a_value(content, after)


def _is_generated_token_expression(relative_path: Path, content: str, match: re.Match[str]) -> bool:
    """Recognize a complete double-quoted OpenSSL token generator in shell or docs."""
    if relative_path.suffix.lower() not in DOCUMENTATION_EXTS | {".sh", ".bash"}:
        return False
    start = match.start(1)
    # Single-quoted shell values are literal; arbitrary substitutions may carry
    # credentials. Accept only the complete double-quoted random generator.
    generated = GENERATED_TOKEN_RE.match(content, start)
    return start > 0 and content[start - 1] == '"' and generated is not None and match.end(1) <= generated.end()
