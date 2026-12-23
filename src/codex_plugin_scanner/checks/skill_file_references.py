"""Check local references and bundled Agent Skills metadata."""

from __future__ import annotations

import re
import stat
from bisect import bisect_left
from collections.abc import Iterator
from pathlib import Path, PureWindowsPath
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt
from markdown_it.parser_inline import ParserInline
from markdown_it.rules_inline.link import link
from markdown_it.rules_inline.state_inline import StateInline
from markdown_it.token import Token

from ..ecosystems.agent_plugins import portable_skill_files
from ..models import CheckResult, Finding, IntegrationResult, Severity
from ..path_support import read_text_file_within_root
from ..skill_frontmatter import parse_skill_metadata, skill_frontmatter_end, skill_optional_field_issue
from .skill_resources import check_skill_resources

_CHECK_NAME = "Local skill file references"
_RULE_ID = "SKILL_LOCAL_REFERENCE_UNAVAILABLE"
_MAX_MARKDOWN_BYTES = 64 * 1024
_MAX_LOCAL_TARGETS = 512
_MAX_FINDINGS = 32
_INLINE_NESTING_LIMIT = "skill_reference_inline_nesting_limit"
_RESOURCE_LINE = re.compile(r"(?:\./)?(?:scripts|references|assets)/(?:[\w.-]+/)*[\w.-]+\.\w+(?=[ \t]*(?:\n|$))")


class _SkillReferenceInlineParser(ParserInline):
    """Record when the inline parser stops checking nested content."""

    def skipToken(self, state: StateInline) -> None:  # noqa: N802 - markdown-it-py parser method name
        if state.pos not in state.cache and state.level >= state.md.options.maxNesting:
            state.env[_INLINE_NESTING_LIMIT] = True
        super().skipToken(state)

    def tokenize(self, state: StateInline) -> None:
        if state.pos < state.posMax and state.level >= state.md.options.maxNesting:
            state.env[_INLINE_NESTING_LIMIT] = True
        super().tokenize(state)


def _link_with_offset(state: StateInline, silent: bool) -> bool:
    """Keep the source position before MarkdownIt consumes the link label."""
    start = state.pos
    first = len(state.tokens)
    matched = link(state, silent)
    if matched and not silent:
        for token in state.tokens[first:]:
            if token.type == "link_open":
                token.meta["skill_link_offset"] = start
                break
    return matched


def _resource_line(state: StateInline, silent: bool) -> bool:
    """Only recognize paths at a real line break outside code spans and link labels."""
    if silent or state.linkLevel or state.pending:
        return False
    if state.pos and (not state.tokens or state.tokens[-1].type not in {"softbreak", "hardbreak"}):
        return False
    matched = _RESOURCE_LINE.match(state.src, state.pos)
    if not matched:
        return False
    resource = state.push("skill_resource", "", 0)
    resource.meta["skill_link_offset"] = state.pos
    resource.attrSet("href", matched.group())
    state.pos = matched.end()
    return True


_MARKDOWN = MarkdownIt("commonmark")
_MARKDOWN.inline = _SkillReferenceInlineParser()
_MARKDOWN.inline.ruler.before("text", "skill_resource", _resource_line)
_MARKDOWN.inline.ruler.at("link", _link_with_offset)


def _local_path(target: str) -> str | None:
    try:
        parsed = urlsplit(target)
        if parsed.netloc:
            return None
        if PureWindowsPath(target).drive:
            return target
        if not parsed.scheme and parsed.path:
            return unquote(parsed.path, errors="strict")
    except (ValueError, UnicodeError):
        # The target is malformed and must not be passed to the filesystem.
        return ""
    return None


def _local_markdown_targets(
    blocks: list[Token], body_start: int, *, include_image_descriptions: bool = True
) -> Iterator[tuple[str, int | None, bool]]:
    for block in blocks:
        if block.type != "inline":
            continue
        line = None
        if block.map is not None and block.map[1] == block.map[0] + 1:
            line = body_start + block.map[0] + 1
        breaks = [index for index, char in enumerate(block.content) if char == "\n"] if line is None else []
        pending = [(child, True) for child in reversed(block.children or ())]
        while pending:
            child, block_relative = pending.pop()
            if child.children and (include_image_descriptions or child.type != "image"):
                # Image descriptions are parsed separately, starting at offset zero.
                use_offsets = block_relative and child.type != "image"
                pending.extend((nested, use_offsets) for nested in reversed(child.children))
            if child.type == "skill_resource" and not block_relative:
                continue
            if child.type not in {"link_open", "image", "skill_resource"}:
                continue
            target = child.attrGet("src" if child.type == "image" else "href")
            if not isinstance(target, str):
                continue
            local = _local_path(target)
            if local is not None:
                source_line = line
                offset = child.meta.get("skill_link_offset")
                if source_line is None and block_relative and block.map and isinstance(offset, int):
                    source_line = body_start + block.map[0] + 1 + bisect_left(breaks, offset)
                yield local, source_line, child.type == "image"


def _markdown_body(content: str) -> tuple[str, int]:
    lines = content.splitlines()
    closing = skill_frontmatter_end(lines)
    start = closing + 1 if closing is not None else 0
    return "\n".join(lines[start:]), start


def _parse_body(body: str) -> tuple[list[Token], bool]:
    environment: dict[str, object] = {}
    blocks = _MARKDOWN.parse(body, environment)
    # MarkdownIt stops parsing the body of a container opened at its nesting limit.
    return blocks, not environment.get(_INLINE_NESTING_LIMIT) and not any(
        block.type in {"blockquote_open", "list_item_open"} and block.level + 1 >= _MARKDOWN.options.maxNesting
        for block in blocks
    )


def linked_skill_documents(content: str) -> tuple[dict[Path, int | None], bool]:
    """Select one hop of local Markdown links. Do not treat images as instructions."""
    body, start = _markdown_body(content)
    if "]" not in body and not any(prefix in body for prefix in ("scripts/", "references/", "assets/")):
        return {}, True
    if len(body.encode("utf-8")) > _MAX_MARKDOWN_BYTES:
        return {}, False
    blocks, complete = _parse_body(body)
    documents: dict[Path, int | None] = {}
    for target, line, image in _local_markdown_targets(blocks, start, include_image_descriptions=False):
        if image or not target or target.endswith("/") or "\x00" in target or "\\" in target:
            continue
        path = Path(target)
        if path.suffix.lower() not in {".md", ".markdown"} or path == Path("SKILL.md"):
            continue
        if path.is_absolute() or PureWindowsPath(target).anchor:
            continue
        if len(documents) >= _MAX_LOCAL_TARGETS and path not in documents:
            return documents, False
        _ = documents.setdefault(path, line)
    return documents, complete


def _reference_issue(skill_root: Path, target: str, *, image: bool) -> str | None:
    if not target or "\0" in target:
        return "A Markdown reference has an invalid local path."
    path = Path(target)
    windows_path = PureWindowsPath(target)
    if path.is_absolute() or windows_path.drive or windows_path.root:
        return "A Markdown reference must use a path relative to the skill directory."
    if "\\" in target:
        return "A Markdown reference must use forward slashes in its local path."
    try:
        resolved = (skill_root / path).resolve()
        if not resolved.is_relative_to(skill_root):
            return "A Markdown reference points outside the skill directory."
        mode = resolved.stat().st_mode
        if image and not stat.S_ISREG(mode):
            return "A Markdown image must point to a regular file in the skill directory."
        if target.endswith("/") and not stat.S_ISDIR(mode):
            return "A Markdown reference ends in a slash but does not point to a directory."
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            return "A Markdown reference must point to a regular file or directory."
    except (FileNotFoundError, NotADirectoryError):
        return "A Markdown reference points to an item missing from the skill directory."
    except (OSError, RuntimeError, ValueError):
        return "A Markdown reference could not be resolved inside the skill directory."
    return None


def check_skill_file_references(
    skill_root: Path, analyzer_name: str, *, file_path: str = "SKILL.md"
) -> tuple[CheckResult, IntegrationResult | None]:
    """Check bounded local references without reading targets or fetching URLs."""
    try:
        skill_root = skill_root.resolve(strict=True)
        content = read_text_file_within_root(skill_root, skill_root / "SKILL.md")
    except (OSError, RuntimeError, UnicodeError):
        message = "Local file references were not checked because SKILL.md could not be read within the scan limit."
        return (
            CheckResult(name=_CHECK_NAME, passed=False, points=0, max_points=0, message=message, completed=False),
            IntegrationResult(name=analyzer_name, status="unavailable", message=message),
        )

    return _check_references(skill_root, analyzer_name, file_path, content)


def _check_references(
    skill_root: Path, analyzer_name: str, file_path: str, content: str
) -> tuple[CheckResult, IntegrationResult | None]:
    findings: list[Finding] = []
    seen: set[tuple[str, bool]] = set()
    body, body_start = _markdown_body(content)
    if len(body.encode("utf-8")) > _MAX_MARKDOWN_BYTES:
        message = "Local file references could not be checked within the Markdown input limit."
        return (
            CheckResult(name=_CHECK_NAME, passed=False, points=0, max_points=0, message=message, completed=False),
            IntegrationResult(name=analyzer_name, status="partial", message=message),
        )

    blocks, complete = _parse_body(body)
    gap: IntegrationResult | None = None
    if not complete:
        message = "Local file references may be incomplete because Markdown reached the nesting limit."
        gap = IntegrationResult(name=analyzer_name, status="partial", message=message)

    for target, line, image in _local_markdown_targets(blocks, body_start):
        # A directory can be a link destination but cannot supply an image.
        if (target, image) in seen:
            continue
        if len(seen) >= _MAX_LOCAL_TARGETS or len(findings) >= _MAX_FINDINGS:
            message = "Local file reference checks reached the scan limit."
            gap = IntegrationResult(name=analyzer_name, status="partial", message=message)
            break
        seen.add((target, image))
        issue = _reference_issue(skill_root, target, image=image)
        if issue:
            findings.append(
                Finding(
                    rule_id=_RULE_ID,
                    severity=Severity.LOW,
                    category="best-practices",
                    title="Local skill reference is unavailable",
                    description=issue,
                    remediation="Bundle the intended item in the skill and link to it with a relative path.",
                    file_path=file_path,
                    line_number=line,
                )
            )
    return (
        CheckResult(
            name=_CHECK_NAME,
            passed=not findings and gap is None,
            points=0,
            max_points=0,
            message=gap.message if gap else f"Checked {len(seen)} local Markdown reference(s).",
            findings=tuple(findings),
            completed=gap is None,
        ),
        gap,
    )


def _check_optional_fields(content: str, file_path: str) -> CheckResult:
    name = "Bundled skill optional fields"
    fields = parse_skill_metadata(content)
    if fields is None:
        return CheckResult(
            name=name,
            passed=False,
            points=0,
            max_points=0,
            completed=False,
            message="Could not parse bundled SKILL.md frontmatter within the scan limit.",
        )
    issue = skill_optional_field_issue(fields)
    return CheckResult(
        name=name,
        passed=issue is None,
        points=0,
        max_points=0,
        message=issue or "No invalid optional skill fields found.",
        findings=()
        if issue is None
        else (
            Finding(
                rule_id="SKILL_OPTIONAL_FIELD_INVALID",
                severity=Severity.LOW,
                category="best-practices",
                title="Bundled skill has an invalid optional field",
                description=f"In SKILL.md, {issue}.",
                remediation="Correct the indicated field or omit it if the skill does not need it.",
                file_path=file_path,
            ),
        ),
    )


def check_bundled_skill_references(
    package_root: Path, scan_root: Path, package_index: int, standalone_skill_roots: set[Path]
) -> tuple[tuple[CheckResult, ...], tuple[IntegrationResult, ...]]:
    """Scan the portable plugin's fixed-location skills once per report."""
    manifests, _ = portable_skill_files(package_root)
    checks: list[CheckResult] = []
    gaps: list[IntegrationResult] = []
    for index, manifest in enumerate(manifests, start=1):
        if standalone_skill_roots and manifest.parent.resolve() in standalone_skill_roots:
            continue
        path = manifest.relative_to(scan_root).as_posix()
        label = f"{package_index}:{index}"
        try:
            content = read_text_file_within_root(package_root, manifest)
            root = manifest.parent.resolve(strict=True)
        except (OSError, RuntimeError, UnicodeError):
            message = "Could not read bundled SKILL.md to check optional fields and local references."
            checks.append(
                CheckResult(name=_CHECK_NAME, passed=False, points=0, max_points=0, message=message, completed=False)
            )
            gaps.append(IntegrationResult(name=f"skill-file-references:{label}", status="unavailable", message=message))
            continue
        layout, layout_gap = check_skill_resources(root, f"skill-resources:{label}", file_path=path)
        checks.append(layout)
        if layout_gap:
            gaps.append(layout_gap)
        optional = _check_optional_fields(content, path)
        checks.append(optional)
        if not optional.completed:
            gaps.append(
                IntegrationResult(name=f"skill-optional-fields:{label}", status="partial", message=optional.message)
            )
        check, gap = _check_references(root, f"skill-file-references:{label}", path, content)
        checks.append(check)
        if gap is not None:
            gaps.append(gap)
    return tuple(checks), tuple(gaps)
