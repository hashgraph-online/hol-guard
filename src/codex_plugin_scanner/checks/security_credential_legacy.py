"""Historical credential matcher for verified prior or hostless runtimes."""

from __future__ import annotations

import bisect
import re
from itertools import pairwise
from pathlib import Path

from .security_failures import ScanBudgetExceededError
from .security_secret_patterns import (
    DOCUMENTATION_EXTS,
    SECRET_PATTERNS,
    SecretPattern,
    _documented_step_spans,
    _field_name_map_spans,
    _is_generated_token_expression,
    _is_symbolic_reference_literal,
    _python_symbolic_reference_spans,
    _screen_route_map_spans,
    _token_union_spans,
    is_pipeline_variable,
)
from .security_shell_reads import ShellCredentialRead, _shell_credential_reads
from .security_test_values import (
    TEST_FILE_RE,
    is_complete_literal,
    is_readable_payload,
    is_self_described_test_value,
    is_test_surface,
)

EXAMPLE_PATH_HINTS = {
    "docs",
    "doc",
    "skills",
    "skill",
    "prompts",
    "prompt",
    "instructions",
    "instruction",
    "examples",
    "example",
    "samples",
    "sample",
    "guides",
    "guide",
    "tutorials",
    "tutorial",
    "rules",
    "tests",
    "test",
    "__tests__",
    "fixtures",
    "fixture",
}
PLACEHOLDER_MARKERS = (
    "redacted",
    "changeme",
    "set-at-runtime",
    "set_at_runtime",
)
EXAMPLE_GENERIC_VALUES = {
    "admin123",
    "adminpass123",
    "mypassword123",
    "password123",
    "secret-value",
    "secure123",
    "securep@ss1",
    "testpass123",
}
ILLUSTRATIVE_PATH_HINTS = {"commands", "examples", "prompts", "rules", "skills"}
ILLUSTRATIVE_CONTEXT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:assert|fixture|mock|pytest|test\(|writeandstage|detectsecrets)\b", re.I),
    re.compile(r"\b(?:example|sample|demo|bad|wrong|good|correct|never|always)\b", re.I),
    re.compile(r"hardcoded secret|in source code|environment variable|env var|set via|\.env", re.I),
)
PROVIDER_PREFIX_PATTERNS: tuple[tuple[re.Pattern[str], int], ...] = (
    (re.compile(r"^AKIA(?P<payload>[0-9A-Z]+)$"), 16),
    (re.compile(r"^(?:ghp_|gho_|ghu_|ghs_)(?P<payload>[A-Za-z0-9]+)$"), 36),
    (re.compile(r"^github_pat_(?P<payload>[A-Za-z0-9_]+)$"), 20),
    (re.compile(r"^glpat-(?P<payload>[A-Za-z0-9\-]+)$"), 20),
    (re.compile(r"^(?:xox[bpas]-|xoxe-|xoxr-|xapp-)(?P<payload>[A-Za-z0-9\-]+)$"), 10),
    (re.compile(r"^sk-(?:proj-|ant-)?(?P<payload>[A-Za-z0-9_-]+)$"), 20),
)
PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN (?P<label>(?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY)-----")
PRIVATE_KEY_FOOTER_TEMPLATE = "-----END {label}-----"


def _is_example_surface(relative_path: Path) -> bool:
    path_parts = {part.lower() for part in relative_path.parts}
    return (
        relative_path.suffix.lower() in DOCUMENTATION_EXTS
        or bool(path_parts & EXAMPLE_PATH_HINTS)
        or bool(TEST_FILE_RE.search(relative_path.name))
    )


def _extract_secret_candidate(detector: SecretPattern, match: re.Match[str]) -> str:
    return match.group(detector.value_group).strip()


def _normalize_secret_candidate(value: str) -> str:
    normalized = value.strip().strip("\"'`")
    if normalized.lower().startswith("bearer "):
        normalized = normalized[7:].strip()
    return normalized


_PURE_SHELL_EXPANSION_RE = re.compile(
    r"^\$\{[A-Za-z_][A-Za-z0-9_]*"
    r"(?:(?::-|-|:=|=|:\?|\?|:\+|\+)(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*)?)?"
    r"\}$"
)
_PURE_TEMPLATE_EXPANSION_RE = re.compile(r"^\{\{[^}]+\}\}$")


def _looks_like_interpolated_secret(value: str) -> bool:
    """True only for complete env/template references with no literal payload."""
    normalized = _normalize_secret_candidate(value)
    return bool(_PURE_SHELL_EXPANSION_RE.fullmatch(normalized) or _PURE_TEMPLATE_EXPANSION_RE.fullmatch(normalized))


BRACKETED_PLACEHOLDER_RE = re.compile(
    r"^(?:<[A-Za-z][A-Za-z0-9 _.,:()/\-]{0,80}>|\[[A-Za-z][A-Za-z0-9 _.,:()/\-]{0,120}\])$"
)


def _is_bracketed_placeholder_text(candidate: str) -> bool:
    """True if a fully-captured string is an enclosed, word-like bracketed placeholder.

    Credential-shaped contents do not qualify: a bare alphanumeric token containing
    a digit (e.g. [hunter2hunter2]) or any alphanumeric run mixing case and digits
    (e.g. [Xk9q-2mZ7], <Prod_Db.Pass2024>) looks like a real secret, not wording.
    """
    if not BRACKETED_PLACEHOLDER_RE.fullmatch(candidate):
        return False
    inner = candidate[1:-1]
    segments = re.findall(r"[A-Za-z0-9]+", inner)
    return not any(
        re.search(r"[0-9]", segment)
        and (len(segments) == 1 or (re.search(r"[a-z]", segment) and re.search(r"[A-Z]", segment)))
        for segment in segments
    )


def _is_bracketed_placeholder_literal(content: str, detector: SecretPattern, match: re.Match[str]) -> bool:
    """True if the matched generic secret value is an enclosed bracketed placeholder.

    Valid placeholders must have matching delimiters (<...> or [...]) and word-like
    placeholder text (e.g. <password>, [redacted - retrieve token via auth]), preventing
    unclosed or real bracket-prefixed credentials from bypassing security checks.
    """
    start = match.start(detector.value_group)
    if start == 0 or content[start - 1] not in "\"'`":
        candidate = match.group(detector.value_group).strip().strip("\"'`")
        return _is_bracketed_placeholder_text(candidate)

    quote = content[start - 1]
    end = content.find(quote, start)
    if end == -1 or "\n" in content[start:end]:
        return False

    literal = content[start:end].strip()
    return _is_bracketed_placeholder_text(literal)


def _looks_like_placeholder_secret(value: str) -> bool:
    """Check if a candidate string matches placeholder heuristic markers on example surfaces."""
    normalized = _normalize_secret_candidate(value)
    lowered = normalized.lower()
    if not normalized:
        return True
    if _looks_like_interpolated_secret(normalized) or _is_bracketed_placeholder_text(normalized):
        return True
    if "..." in normalized or "…" in normalized:
        return True
    if lowered.startswith(("your-", "your_", "your", "example-", "sample-", "demo-")):
        return True
    if lowered.endswith(("-here", "_here", "example", "sample")):
        return True
    if lowered in PLACEHOLDER_MARKERS:
        return True
    return bool(re.search(r"(?i)(?:^|[-_])(x{4,}|\*{3,})(?:[-_]|$)", normalized))


def _normalized_alnum(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", _normalize_secret_candidate(value).lower())


def _ascending_run_stats(value: str) -> tuple[int, int]:
    if not value:
        return 0, 0
    longest = 1
    current = 1
    coverage = 0
    for previous, token in pairwise(value):
        if ord(token) == ord(previous) + 1:
            current += 1
            longest = max(longest, current)
        else:
            if current >= 4:
                coverage += current
            current = 1
    if current >= 4:
        coverage += current
    return longest, coverage


def _provider_payload(value: str) -> tuple[str, int] | None:
    normalized = _normalize_secret_candidate(value)
    for pattern, minimum_length in PROVIDER_PREFIX_PATTERNS:
        match = pattern.fullmatch(normalized)
        if match:
            return match.group("payload"), minimum_length
    return None


def _looks_like_synthetic_provider_candidate(value: str) -> bool:
    provider_payload = _provider_payload(value)
    if provider_payload is None:
        return False
    payload, _minimum_length = provider_payload
    normalized = _normalized_alnum(payload)
    if len(normalized) < 8:
        return False
    longest_run, coverage = _ascending_run_stats(normalized)
    return longest_run >= 8 and coverage / len(normalized) >= 0.6


def _looks_like_incomplete_provider_candidate(value: str) -> bool:
    provider_payload = _provider_payload(value)
    if provider_payload is None:
        return False
    payload, minimum_length = provider_payload
    normalized = _normalized_alnum(payload)
    return len(normalized) < minimum_length


def _looks_like_example_generic_secret(value: str) -> bool:
    normalized = _normalize_secret_candidate(value).lower()
    return normalized in EXAMPLE_GENERIC_VALUES


def _newline_offsets(content: str) -> tuple[int, ...]:
    return tuple(match.start() for match in re.finditer("\n", content))


def _line_number_for_offset(content: str, offset: int, offsets: tuple[int, ...] | None = None) -> int:
    newline_offsets = offsets if offsets is not None else _newline_offsets(content)
    return bisect.bisect_left(newline_offsets, offset) + 1


def _has_illustrative_context(
    relative_path: Path,
    content: str,
    offset: int,
    *,
    lines: list[str] | None = None,
    offsets: tuple[int, ...] | None = None,
) -> bool:
    if {part.lower() for part in relative_path.parts} & ILLUSTRATIVE_PATH_HINTS:
        return True
    context_lines = lines if lines is not None else content.splitlines()
    line_number = _line_number_for_offset(content, offset, offsets)
    start = max(0, line_number - 3)
    end = min(len(context_lines), line_number + 2)
    context = "\n".join(context_lines[start:end])
    return any(pattern.search(context) for pattern in ILLUSTRATIVE_CONTEXT_PATTERNS)


def _private_key_looks_like_placeholder(body_lines: list[str]) -> bool:
    body_text = "\n".join(body_lines)
    if _looks_like_placeholder_secret(body_text):
        return True
    placeholder_lines = {"mii...", "[redacted]", "redacted", "secret-key-material"}
    lowered_lines = [line.lower() for line in body_lines]
    return any(line in placeholder_lines or "redacted" in line for line in lowered_lines)


def _extract_inline_private_key_body(line: str, header: str) -> list[str]:
    header_index = line.find(header)
    if header_index == -1:
        return []
    tail = line[header_index + len(header) :]
    if "\\n" not in tail:
        return []
    body_lines: list[str] = []
    for fragment in tail.split("\\n")[1:]:
        cleaned = fragment.strip().strip("\"'`),;}]")
        if cleaned:
            body_lines.append(cleaned)
    return body_lines


def _first_private_key_line(
    relative_path: Path,
    content: str,
    *,
    lines: list[str] | None = None,
) -> int | None:
    content_lines = lines if lines is not None else content.splitlines()
    # The body uses splitlines(), including CR-only and Unicode separators.
    # Derive its index from those exact boundaries rather than LF offsets.
    starts = []
    offset = 0
    for line in content.splitlines(keepends=True):
        starts.append(offset)
        offset += len(line)
    example_surface = _is_example_surface(relative_path)
    for match in PRIVATE_KEY_HEADER_RE.finditer(content):
        line_number = bisect.bisect_right(starts, match.start())
        label = match.group("label")
        footer = PRIVATE_KEY_FOOTER_TEMPLATE.format(label=label)
        header = match.group(0)
        body_lines = _extract_inline_private_key_body(content_lines[line_number - 1], header)
        has_footer = False
        for candidate_line in content_lines[line_number:]:
            stripped = candidate_line.strip()
            if not stripped:
                if body_lines:
                    break
                continue
            if stripped == footer:
                has_footer = True
                break
            if stripped.startswith("-----END ") or stripped.startswith("-----BEGIN ") or stripped == "```":
                break
            body_lines.append(stripped)
        if not body_lines:
            continue
        body_text = "".join(body_lines)
        if example_surface and _private_key_looks_like_placeholder(body_lines):
            continue
        if len(body_text) >= 32:
            return line_number
        if has_footer:
            return line_number
    return None


def _should_skip_secret_match(
    relative_path: Path,
    content: str,
    detector: SecretPattern,
    match: re.Match[str],
    *,
    lines: list[str] | None = None,
    offsets: tuple[int, ...] | None = None,
    field_name_spans: tuple[tuple[int, int], ...] = (),
    python_reference_spans: frozenset[tuple[int, int]] = frozenset(),
    shell_read_spans: tuple[tuple[int, int], ...] = (),
) -> bool:
    """Decide whether a match qualifies for a scoped non-secret or example exemption."""
    candidate = _extract_secret_candidate(detector, match)
    if _looks_like_interpolated_secret(candidate):
        return True
    # Fully-enclosed bracketed placeholders (<password>, [redacted...]) are universal documentation
    # markers allowed across all scanned paths, but bare prefix unclosed credentials remain guarded.
    if detector.kind == "generic" and _is_bracketed_placeholder_literal(content, detector, match):
        return True
    if detector.kind == "generic" and _provider_payload(candidate) is None:
        if _is_symbolic_reference_literal(relative_path, content, match, python_reference_spans):
            return True
        if _is_generated_token_expression(relative_path, content, match):
            return True
        if is_pipeline_variable(content, *match.span(detector.value_group)):
            return True
        for spans in (field_name_spans, shell_read_spans):
            span_index = bisect.bisect_right(spans, (match.start(), len(content))) - 1
            if span_index >= 0:
                start, end = spans[span_index]
                if start <= match.start() and match.end() <= end:
                    return True
    if not _is_example_surface(relative_path):
        return False
    if _looks_like_placeholder_secret(candidate):
        return True
    effective_kind = detector.kind
    if effective_kind == "generic" and _provider_payload(candidate) is not None:
        effective_kind = "provider"
    if effective_kind == "generic":
        return _looks_like_example_generic_secret(candidate) or (
            is_test_surface(relative_path)
            and is_complete_literal(content, *match.span(detector.value_group))
            and is_self_described_test_value(_normalize_secret_candidate(candidate))
        )
    if effective_kind == "provider":
        payload = _provider_payload(candidate)
        if (
            payload is not None
            and is_test_surface(relative_path)
            and _looks_like_incomplete_provider_candidate(candidate)
            and is_complete_literal(content, *match.span(detector.value_group))
            and is_readable_payload(payload[0])
        ):
            return True
        if not _has_illustrative_context(relative_path, content, match.start(), lines=lines, offsets=offsets):
            return False
        return _looks_like_synthetic_provider_candidate(candidate) or _looks_like_incomplete_provider_candidate(
            candidate
        )
    return False


def _first_hardcoded_secret_line(
    relative_path: Path, content: str, *, shell_reads: tuple[ShellCredentialRead, ...] | None = None, max_matches: int
) -> int | None:
    """Find the first retained secret line while enforcing the per-file match budget."""
    offsets = _newline_offsets(content)
    lines = content.splitlines()
    python_reference_spans = _python_symbolic_reference_spans(relative_path, content)
    reads = _shell_credential_reads(relative_path, content) if shell_reads is None else shell_reads
    shell_read_spans = tuple(read.span for read in reads)
    field_name_spans = tuple(
        sorted(
            _field_name_map_spans(relative_path, content)
            + _screen_route_map_spans(relative_path, content)
            + _token_union_spans(relative_path, content)
            + _documented_step_spans(relative_path, content)
        )
    )
    first_line = _first_private_key_line(relative_path, content, lines=lines)
    first_offset: int | None = None
    matches_seen = 0
    for detector in SECRET_PATTERNS:
        if detector.kind == "private_key":
            continue
        for match in detector.pattern.finditer(content):
            matches_seen += 1
            if matches_seen > max_matches:
                raise ScanBudgetExceededError(f"secret matches exceeded {max_matches} in {relative_path}")
            if first_offset is not None and match.start() >= first_offset:
                break
            if _should_skip_secret_match(
                relative_path,
                content,
                detector,
                match,
                lines=lines,
                offsets=offsets,
                field_name_spans=field_name_spans,
                python_reference_spans=python_reference_spans,
                shell_read_spans=shell_read_spans,
            ):
                continue
            first_offset = match.start()
            line_number = _line_number_for_offset(content, match.start(), offsets)
            if first_line is None or line_number < first_line:
                first_line = line_number
    return first_line
