"""Code quality checks (10 points)."""

from __future__ import annotations

import re
from pathlib import Path

from ..models import CheckResult, Finding, Severity
from ..path_support import resolves_within_root
from .code_syntax import python_dynamic_calls, script_without_comments

CODE_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}
EXCLUDED_DIRS = {"node_modules", ".git", "dist", ".next", "coverage", "__pycache__", ".venv", "venv"}

# A direct eval call is dangerous.  The prior word-boundary matcher also
# classified Puppeteer's $eval/$$eval and arbitrary member calls (client.eval)
# as dynamic execution, although none invokes the global eval function.
# A noncapturing regex group cannot start a call argument.
DIRECT_EVAL_RE = re.compile(r"(?<![\w$.#])eval\s*(?:\?\.)?\s*\((?!\?:)")
# Advance only through complete labels. Searching from an arbitrary offset
# could mistake a closing quote for the start of a label.
STATIC_LABEL_RE = re.compile(
    r"(?:[\w \t$={:]{0,160}[=:\[])?[ \t]{0,40}"
    r"""(?P<quote>['"])(?:[\w ,./-]|\(\)){0,240}(?P=quote)"""
    r"[ \t}\]]{0,40}(?:[,;]|\r?$)"
)
EXPLICIT_GLOBAL_EVAL_RE = re.compile(
    r"(?<![\w$.#])(?:globalThis|window|global|builtins|__builtins__)"
    r"\s*(?:\?\.|\.)\s*eval\s*(?:\?\.)?\s*\("
)
FUNCTION_RE = re.compile(r"new\s+Function\s*\(")
# Workers reach the global eval through ``self``. Many scripts also use the name
# for a saved ``this``, whose eval is an ordinary method.
SELF_EVAL_RE = re.compile(r"(?<![\w$.#])self\s*(?:\?\.|\.)\s*eval\s*(?:\?\.)?\s*\(")
# Only a declaration, an assignment or a parameter gives the name another value;
# passing it to a call or testing it does not.
_SELF_IN_LIST = r"[^()]{0,400}(?<![\w$.#])self(?![\w$])[^()]{0,400}"
SELF_BINDING_RE = re.compile(
    r"(?<![\w$.#])self\s*=(?!=)"
    r"|(?<![\w$.#])(?:function|catch)\b[^(){};]{0,200}\(" + _SELF_IN_LIST + r"\)"
    r"|\(" + _SELF_IN_LIST + r"\)\s*(?::[^=;{}]{0,200})?=>"
    r"|(?<![\w$.#])(?!(?:if|while|for|switch|with)\b)[\w$]+\s*\(" + _SELF_IN_LIST + r"\)\s*\{"
    r"|(?<![\w$.#])(?:const|let|var)\s*[{\[][^=;]{0,400}(?<![\w$.#])self(?![\w$])[^=;]{0,400}="
    r"|(?<![\w$.#])import\b[^;'\"]{0,400}(?<![\w$.#])self(?![\w$])[^;'\"]{0,400}\bfrom\b"
)
DECLARATION_SUFFIX_RE = re.compile(
    r"[ \t]*(?:/\*[^\r\n]*\*/[ \t]*)?"
    r"(?:\{|:[ \t]*(?:[^={;\r\n]|=>)+[ \t]*(?:\{|;))"
)
SINGLE_LINE_DECLARATION_RE = re.compile(
    r"eval\s*\(.*\)[ \t]*(?:/\*[^\r\n]*\*/[ \t]*)?"
    r"(?:\{|:[ \t]*(?:[^={;\r\n]|=>)+[ \t]*(?:\{|;))"
)
INTERPOLATED_TEMPLATE_PATTERN = r"`[^`]*\$\{[^}]+\}[^`]*`"
TS_TEMPLATE_SUFFIX_PATTERN = r"(?:[ \t]+(?:as|satisfies)[ \t]+[^;\n]+)?"
SHELL_CALL_PATTERN = r"(?:execSync|spawnSync|exec|spawn)"
SHELL_RECEIVER_PATTERN = (
    r"(?<![\w$])(?:child_process|childProcess|cp|"
    r"require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\))"
)
# ``"git log " + name`` builds the same command as a template does.
QUOTED_TEXT_PATTERN = r"""(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')"""
JOINED_TEXT_PATTERN = rf"(?:{QUOTED_TEXT_PATTERN}\s*\+\s*)+[A-Za-z_$(]"
BUILT_TEXT_PATTERN = rf"(?:{INTERPOLATED_TEMPLATE_PATTERN}|{JOINED_TEXT_PATTERN})"
DIRECT_SHELL_TEMPLATE_RE = re.compile(
    rf"(?<![\w.]){SHELL_CALL_PATTERN}\s*\(\s*{BUILT_TEXT_PATTERN}",
    re.S,
)
MEMBER_SHELL_TEMPLATE_RE = re.compile(
    rf"{SHELL_RECEIVER_PATTERN}\s*\.\s*{SHELL_CALL_PATTERN}\s*\(\s*{BUILT_TEXT_PATTERN}",
    re.S,
)
INTERPOLATED_TEMPLATE_ASSIGNMENT_RE = re.compile(
    rf"\b(?:export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)"
    rf"(?:\s*:\s*[^=;\n]+)?\s*=\s*{BUILT_TEXT_PATTERN}"
    rf"{TS_TEMPLATE_SUFFIX_PATTERN}[ \t]*;?",
    re.S,
)


def _find_code_files(plugin_dir: Path, files: tuple[Path, ...] | None = None) -> list[Path]:
    if files is not None:
        return [
            path
            for path in files
            if path.is_file()
            and not path.is_symlink()
            and path.suffix in CODE_EXTS
            and resolves_within_root(plugin_dir, path, require_exists=True)
        ]
    discovered: list[Path] = []
    for p in plugin_dir.rglob("*"):
        if not p.is_file() or p.suffix not in CODE_EXTS:
            continue
        if any(part in EXCLUDED_DIRS for part in p.parts):
            continue
        if not resolves_within_root(plugin_dir, p, require_exists=True):
            continue
        discovered.append(p)
    return discovered


def _shell_call_uses_variable(content: str, variable: str) -> bool:
    escaped_variable = re.escape(variable)
    variable_boundary = r"(?![\w$])"
    direct_call = re.compile(rf"(?<![\w.]){SHELL_CALL_PATTERN}\s*\(\s*{escaped_variable}{variable_boundary}")
    member_call = re.compile(
        rf"{SHELL_RECEIVER_PATTERN}\s*\.\s*{SHELL_CALL_PATTERN}\s*\(\s*"
        rf"{escaped_variable}{variable_boundary}"
    )
    return bool(direct_call.search(content) or member_call.search(content))


def _has_shell_injection_pattern(content: str) -> bool:
    if DIRECT_SHELL_TEMPLATE_RE.search(content) or MEMBER_SHELL_TEMPLATE_RE.search(content):
        return True

    for assignment in INTERPOLATED_TEMPLATE_ASSIGNMENT_RE.finditer(content):
        if _shell_call_uses_variable(content[assignment.end() :], assignment.group("name")):
            return True
    return False


def _matching_paren(content: str, opening_paren: int) -> int | None:
    """Find the matching parenthesis without treating quoted strings as syntax."""
    depth = 0
    quote: str | None = None
    escaped = False
    for index in range(opening_paren, len(content)):
        character = content[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if character in {"'", '"', "`"}:
            quote = character
        elif character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def _is_eval_declaration(content: str, match: re.Match[str]) -> bool:
    """Do not classify a method/function declaration named eval as a call."""
    closing_paren = _matching_paren(content, match.end() - 1)
    if closing_paren is None:
        return False

    # A declaration body or TypeScript signature must start on the same line as
    # the closing parameter delimiter.  Consuming a newline here would mistake
    # a valid direct call followed by a standalone block for a method body.
    if DECLARATION_SUFFIX_RE.match(content, closing_paren + 1):
        return True

    # The balanced-parenthesis helper intentionally remains lightweight and
    # does not parse regular-expression literals.  A same-line declaration
    # fallback still recognizes e.g. `eval(value = /)/) {}` without allowing a
    # following-line block to suppress a direct call.
    line_end = content.find("\n", match.start())
    if line_end == -1:
        line_end = len(content)
    if SINGLE_LINE_DECLARATION_RE.match(content, match.start(), line_end):
        return True

    line_start = content.rfind("\n", 0, match.start()) + 1
    prefix = content[line_start : match.start()].strip()
    return bool(re.search(r"(?:^|\s)def$", prefix))


def _is_member_access_eval(content: str, match: re.Match[str]) -> bool:
    """Return whether eval is preceded by member-access punctuation."""
    index = match.start()
    while index:
        if content[index - 1].isspace():
            index -= 1
            continue
        if index >= 2 and content[index - 2 : index] == "*/":
            comment_start = content.rfind("/*", 0, index - 2)
            if comment_start == -1:
                break
            index = comment_start
            continue
        line_start = max(content.rfind("\n", 0, index), content.rfind("\r", 0, index)) + 1
        comment_start = content.rfind("//", line_start, index)
        if comment_start != -1:
            index = comment_start
            continue
        break
    return index > 0 and content[index - 1] == "."


def _standalone_script_comment(line: str) -> bool:
    text = line.strip(" \t\r")
    # Do not hide a block terminator, template expression, or JSX boundary.
    if any(marker in text for marker in ("`", "{", "}", "<", ">")):
        return False
    if text.startswith("//"):
        # These separators end a line comment but can also occur in a quoted string.
        # Only mask the whole physical line when every segment is a comment.
        segments = re.split(r"[\u2028\u2029]", text)
        return "*/" not in text and all(part.lstrip(" \t").startswith("//") for part in segments)
    return text.startswith("/*") and text.endswith("*/") and text.find("*/") == len(text) - 2


def _mask_dynamic_call_labels(content: str, *, script_comments: bool) -> str:
    if "eval" not in content and "Function" not in content:
        return content
    lines = content.split("\n")
    continued = False
    for index, line in enumerate(lines):
        skip = continued
        continued = line.removesuffix("\r").endswith("\\")
        if skip or ("eval" not in line and "Function" not in line):
            continue
        if script_comments and _standalone_script_comment(line):
            lines[index] = line.replace("eval", "    ").replace("Function", "        ")
            continue
        if "eval()" not in line and "new Function()" not in line:
            continue
        parts: list[str] = []
        offset = 0
        while match := STATIC_LABEL_RE.match(line, offset):
            parts.append(match[0].replace("eval()", "      ").replace("new Function()", " " * len("new Function()")))
            offset = match.end()
        if parts:
            lines[index] = "".join(parts) + line[offset:]
    return "\n".join(lines)


def _has_direct_eval_call(content: str) -> bool:
    for match in DIRECT_EVAL_RE.finditer(content):
        if _is_member_access_eval(content, match):
            continue
        if not _is_eval_declaration(content, match):
            return True
    return bool(EXPLICIT_GLOBAL_EVAL_RE.search(content))


def _dynamic_calls(content: str, *, python: bool) -> tuple[bool, bool]:
    """Whether a file calls ``eval`` and whether it calls ``new Function``."""
    if "eval" not in content and "Function" not in content:
        return False, False
    labelled = _mask_dynamic_call_labels(content, script_comments=not python)
    if python:
        # Python cannot spell ``new Function``, so only text can hold it.
        calls = python_dynamic_calls(content, DIRECT_EVAL_RE, FUNCTION_RE)
        direct, constructor = _has_direct_eval_call(labelled), FUNCTION_RE.search(labelled) is not None
        if calls is None:
            return direct, constructor
        return calls.direct_eval, calls.script_constructor and constructor
    code = script_without_comments(content)
    if code is not None:
        labelled = _mask_dynamic_call_labels(code, script_comments=True)
    worker = SELF_EVAL_RE.search(labelled) is not None and SELF_BINDING_RE.search(labelled) is None
    return worker or _has_direct_eval_call(labelled), bool(FUNCTION_RE.search(labelled))


def check_no_eval(plugin_dir: Path, files: tuple[Path, ...] | None = None) -> CheckResult:
    findings: list[str] = []
    for fpath in _find_code_files(plugin_dir, files):
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        direct, constructor = _dynamic_calls(content, python=fpath.suffix == ".py")
        if direct:
            findings.append(f"{fpath.relative_to(plugin_dir)}: eval()")
        if constructor:
            findings.append(f"{fpath.relative_to(plugin_dir)}: new Function()")
    if not findings:
        return CheckResult(
            name="No eval or Function constructor",
            passed=True,
            points=5,
            max_points=5,
            message="No eval() or new Function() usage detected",
        )
    return CheckResult(
        name="No eval or Function constructor",
        passed=False,
        points=0,
        max_points=5,
        message=f"Found: {', '.join(findings[:3])}",
        findings=tuple(
            Finding(
                rule_id="DANGEROUS_DYNAMIC_EXECUTION",
                severity=Severity.HIGH,
                category="code-quality",
                title="Dynamic code execution detected",
                description=f"{entry} uses eval() or new Function().",
                remediation="Remove dynamic code evaluation and replace it with explicit control flow.",
                file_path=entry.split(":")[0],
            )
            for entry in findings
        ),
    )


def _script_code(path: Path, content: str) -> str:
    code = None if path.suffix == ".py" else script_without_comments(content)
    return content if code is None else code


def check_no_shell_injection(plugin_dir: Path, files: tuple[Path, ...] | None = None) -> CheckResult:
    findings: list[str] = []
    for fpath in _find_code_files(plugin_dir, files):
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if _has_shell_injection_pattern(content) and _has_shell_injection_pattern(_script_code(fpath, content)):
            findings.append(str(fpath.relative_to(plugin_dir)))
    if not findings:
        return CheckResult(
            name="No shell injection patterns",
            passed=True,
            points=5,
            max_points=5,
            message="No shell injection patterns detected",
        )
    return CheckResult(
        name="No shell injection patterns",
        passed=False,
        points=0,
        max_points=5,
        message=f"Shell injection patterns in: {', '.join(findings)}",
        findings=tuple(
            Finding(
                rule_id="SHELL_INJECTION_PATTERN",
                severity=Severity.HIGH,
                category="code-quality",
                title="Potential shell injection pattern detected",
                description=f"{path} interpolates untrusted values into a shell execution call.",
                remediation="Pass arguments as structured arrays and validate user-controlled input before execution.",
                file_path=path,
            )
            for path in findings
        ),
    )


def run_code_quality_checks(plugin_dir: Path) -> tuple[CheckResult, ...]:
    return (
        check_no_eval(plugin_dir),
        check_no_shell_injection(plugin_dir),
    )
