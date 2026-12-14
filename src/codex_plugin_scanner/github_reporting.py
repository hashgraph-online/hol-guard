"""GitHub pull request reporting helpers for repo-side Guard workflows."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import cast
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from .evidence_lifetime import parse_timestamp
from .github_request import REQUEST_TIMEOUT_SECONDS, github_request_json
from .markdown_support import escape_markdown_text
from .models import GRADE_LABELS, SEVERITY_ORDER, Finding, ScanResult, max_severity
from .pr_comment_projection import ScanProjection, project_scan, project_verify
from .universal_result import build_scan_decision_metadata

PR_COMMENT_MARKER = "<!-- hol-guard-pr-comment -->"
VALID_PR_COMMENT_MODES = frozenset({"auto", "always", "off"})
VALID_PR_COMMENT_STYLES = frozenset({"concise", "detailed"})
HOL_PLUGINS_LISTING_URL = "https://hol.org/plugins/connect"
HOL_PLUGINS_SCAN_LIMITS_URL = "https://hol.org/plugins/trust-score/scan-limits"


@dataclass(frozen=True, slots=True)
class GitHubPrCommentConfig:
    mode: str
    style: str
    max_findings: int


@dataclass(frozen=True, slots=True)
class GitHubPrCommentResult:
    status: str
    comment_id: str = ""
    comment_url: str = ""


@dataclass(frozen=True, slots=True)
class ScanQualitySignals:
    """Quality context shown beside the scan verdict without changing its gate."""

    score_delta: int
    check_coverage_percent: int
    points_covered: int
    points_available: int
    confidence: str
    freshness: str
    evidence_age: str
    first_remediation: str | None


def build_scan_quality_signals(
    result: ScanResult,
    *,
    raw_score: int | None = None,
    effective_score: int | None = None,
    source_revision: str | None = None,
    now: datetime | None = None,
    _projection: ScanProjection | None = None,
) -> ScanQualitySignals:
    """Derive display-only scan context from the shared universal result metadata."""

    resolved_effective_score = result.score if effective_score is None else effective_score
    resolved_raw_score = resolved_effective_score if raw_score is None else raw_score
    metadata = build_scan_decision_metadata(
        result,
        profile="default",
        policy_pass=True,
        verify_pass=True,
        raw_score=resolved_raw_score,
        effective_score=resolved_effective_score,
        source_revision=source_revision,
        now=now,
    )
    coverage = metadata.coverage
    decision = metadata.decision
    collected_at = parse_timestamp(result.timestamp)
    current_time = now or datetime.now(timezone.utc)
    if _projection is None:
        evidence_age = _format_evidence_age(collected_at, current_time)
        first_remediation = next(
            (finding.remediation for finding in _sorted_findings(result.findings) if finding.remediation),
            None,
        )
    else:
        evidence_age = _projection.age
        first_remediation = (
            None
            if _projection.first_remediation is None
            else result.findings[_projection.first_remediation].remediation
        )
    return ScanQualitySignals(
        score_delta=resolved_effective_score - resolved_raw_score,
        check_coverage_percent=int(coverage["checkCoveragePercent"]),
        points_covered=int(coverage["pointsCovered"]),
        points_available=int(coverage["pointsAvailable"]),
        confidence=str(decision["confidence"]),
        freshness=str(decision["freshness"]),
        evidence_age=evidence_age,
        first_remediation=first_remediation,
    )


def _format_evidence_age(collected_at: datetime | None, now: datetime) -> str:
    if collected_at is None:
        return "unknown"
    age_seconds = max(0, int((now - collected_at).total_seconds()))
    if age_seconds < 60:
        return "0m"
    if age_seconds < 3600:
        return f"{age_seconds // 60}m"
    if age_seconds < 86400:
        return f"{age_seconds // 3600}h"
    return f"{age_seconds // 86400}d"


def _sorted_findings(findings: tuple[Finding, ...]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda finding: (
            -SEVERITY_ORDER[finding.severity],
            finding.rule_id,
            finding.file_path or "",
            finding.line_number or 0,
        ),
    )


def resolve_pr_comment_config(
    *,
    default_mode: str,
    default_style: str,
    default_max_findings: int,
    configured_mode: str | None,
    configured_style: str | None,
    configured_max_findings: int | None,
) -> GitHubPrCommentConfig:
    mode = default_mode if default_mode in VALID_PR_COMMENT_MODES else "auto"
    if default_mode == "auto" and configured_mode in VALID_PR_COMMENT_MODES:
        mode = configured_mode
    style = default_style if default_style in VALID_PR_COMMENT_STYLES else "concise"
    if default_style == "concise" and configured_style in VALID_PR_COMMENT_STYLES:
        style = configured_style
    max_findings = default_max_findings if default_max_findings > 0 else 5
    if default_max_findings == 5 and configured_max_findings is not None and configured_max_findings > 0:
        max_findings = configured_max_findings
    return GitHubPrCommentConfig(mode=mode, style=style, max_findings=max_findings)


def load_pull_request_number(event_path: str) -> int | None:
    try:
        payload = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except OSError:
        return None
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    pull_request = payload.get("pull_request")
    if isinstance(pull_request, dict):
        number = pull_request.get("number")
        if isinstance(number, int):
            return number
    issue = payload.get("issue")
    if isinstance(issue, dict) and isinstance(issue.get("pull_request"), dict):
        number = issue.get("number")
        if isinstance(number, int):
            return number
    return None


def should_manage_pr_comment(
    *,
    mode: str,
    event_name: str,
    pull_request_number: int | None,
) -> bool:
    if mode == "off":
        return False
    if pull_request_number is None:
        return False
    if mode == "always":
        return True
    return event_name in {"pull_request", "pull_request_target"}


def build_scan_pr_comment_body(
    *,
    result: ScanResult,
    profile: str,
    policy_pass: bool,
    style: str,
    max_findings_to_render: int,
    listing_hint_repository: str = "",
    raw_score: int | None = None,
    effective_score: int | None = None,
    source_revision: str | None = None,
    now: datetime | None = None,
) -> str:
    scan_now = now or datetime.now(timezone.utc)
    collected = parse_timestamp(result.timestamp)
    age = None if collected is None else int((scan_now - collected).total_seconds())
    projection = project_scan(
        result.findings,
        limit=max_findings_to_render,
        detailed=style == "detailed",
        passed=policy_pass,
        age=age,
    )
    if projection is None:
        severity = max_severity(result.findings)
        severity_label = severity.value if severity is not None else "none"
        guard_status = "pass" if policy_pass else "blocked"
    else:
        severity_label = ("none", "info", "low", "medium", "high", "critical")[projection.severity]
        guard_status = "pass" if projection.passed else "blocked"
    grade_label = GRADE_LABELS.get(result.grade, "Unknown")
    quality = build_scan_quality_signals(
        result,
        raw_score=raw_score,
        effective_score=effective_score,
        source_revision=source_revision,
        now=scan_now,
        _projection=projection,
    )
    lines = [
        PR_COMMENT_MARKER,
        "## Guard repo scan",
        "",
        f"- Verdict: `{guard_status}`",
        f"- Score: `{result.score}/100` ({result.grade} - {grade_label})",
        f"- Score delta: `{quality.score_delta:+d}` points",
        f"- Policy profile: `{profile}`",
        f"- Max severity: `{severity_label}`",
        f"- Findings: `{sum(result.severity_counts.values())}`",
        f"- Check coverage: `{quality.check_coverage_percent}%`",
        f"- Points earned: `{quality.points_covered}/{quality.points_available}`",
        f"- Confidence: `{quality.confidence}`",
        f"- Evidence freshness: `{quality.freshness}`",
        f"- Evidence age: `{quality.evidence_age}`",
    ]
    if quality.first_remediation:
        lines.append(f"- First remediation: {escape_markdown_text(quality.first_remediation)}")
    if result.scope == "repository":
        lines.append(f"- Local plugin targets: `{len(result.plugin_results)}`")
        lines.append(f"- Skipped marketplace entries: `{len(result.skipped_targets)}`")
    if style == "detailed":
        if projection is None:
            findings_to_render = tuple(result.findings[:max_findings_to_render])
            lines.extend(_render_findings_section(findings_to_render, max_findings_to_render, len(result.findings)))
        else:
            lines.extend(("", "### Top findings"))
            if projection.empty:
                lines.append("- No findings.")
            lines.extend(
                _render_finding_line(result.findings[ordinal], location) for ordinal, location in projection.rows
            )
            if projection.omitted:
                lines.append(f"- …and {len(result.findings) - max_findings_to_render} more.")
    if listing_hint_repository:
        lines.extend(_render_listing_hint(listing_hint_repository))
    return "\n".join(lines)


def _render_listing_hint(repository: str) -> list[str]:
    attribution = {"utm_source": "hol_marketplace", "utm_medium": "plugins_pr_comment"}
    query = urlencode({"repo": repository, **attribution})
    limits_query = urlencode({**attribution, "utm_content": "scan_limits"})
    return [
        "",
        f"This repository's HOL Plugins listing and the published advisories matched to it: "
        f"[{HOL_PLUGINS_LISTING_URL}]({HOL_PLUGINS_LISTING_URL}?{query})",
        "",
        "HOL's plugin scan reads files without running them. "
        f"[What it checks and cannot catch]({HOL_PLUGINS_SCAN_LIMITS_URL}?{limits_query})",
    ]


def build_verify_pr_comment_body(
    *,
    verification_payload: dict[str, object],
    style: str,
    max_findings_to_render: int,
    listing_hint_repository: str = "",
) -> str:
    verify_pass = bool(verification_payload.get("verify_pass"))
    cases = verification_payload.get("cases", [])
    case_items = cast(list[object], cases) if isinstance(cases, list) else []
    projection = project_verify(
        case_items, limit=max_findings_to_render, detailed=style == "detailed", passed=verify_pass
    )
    check_count = len(case_items)
    if projection is not None:
        verify_pass = projection.passed
        check_count = projection.total
    status = "pass" if verify_pass else "blocked"
    lines = [
        PR_COMMENT_MARKER,
        "## Guard verification",
        "",
        f"- Verdict: `{status}`",
        f"- Checks: `{check_count}`",
    ]
    if style == "detailed":
        if projection is None:
            selected = [
                (case, bool(case.get("passed")))
                for case in case_items[:max_findings_to_render]
                if isinstance(case, dict)
            ]
        else:
            selected = [(cast(dict[str, object], case_items[ordinal]), passed) for ordinal, passed in projection.rows]
        for case, passed in selected:
            component = str(case.get("component") or "unknown")
            name = str(case.get("name") or "unnamed")
            message = str(case.get("message") or "")
            icon = "✅" if passed else "⚠️"
            lines.append(
                f"- {icon} `{escape_markdown_text(component)}` {escape_markdown_text(name)}: "
                f"{escape_markdown_text(message)}"
            )
    if listing_hint_repository:
        lines.extend(_render_listing_hint(listing_hint_repository))
    return "\n".join(lines)


def upsert_pr_comment(
    *,
    repository: str,
    pull_request_number: int,
    token: str,
    api_base_url: str,
    body: str,
) -> GitHubPrCommentResult:
    comments_url = _repo_comments_url(
        api_base_url=api_base_url,
        repository=repository,
        pull_request_number=pull_request_number,
    )
    comments = _list_pr_comments(comments_url, token)
    existing_comment = _find_existing_pr_comment(comments)
    if existing_comment is None:
        created_comment = _request_json("POST", comments_url, token, {"body": body})
        return _parse_comment_result(created_comment, status="created")
    comment_id = existing_comment.get("id")
    existing_body = existing_comment.get("body")
    if isinstance(existing_body, str) and existing_body == body and isinstance(comment_id, int):
        return _parse_comment_result(existing_comment, status="unchanged")
    if not isinstance(comment_id, int):
        raise RuntimeError("GitHub comment response is missing an id.")
    updated_comment = _request_json(
        "PATCH",
        _repo_comment_url(api_base_url=api_base_url, repository=repository, comment_id=comment_id),
        token,
        {"body": body},
    )
    return _parse_comment_result(updated_comment, status="updated")


def _list_pr_comments(
    comments_url: str,
    token: str,
) -> list[dict[str, object]]:
    comments: list[dict[str, object]] = []
    next_url: str | None = _url_with_query_value(comments_url, "per_page", "100")
    while next_url is not None:
        payload, link_header = _request_json_with_headers("GET", next_url, token)
        if not isinstance(payload, list):
            raise RuntimeError("GitHub comment lookup returned an unexpected response.")
        comments.extend(payload)
        next_url = _next_link_url(link_header)
    return comments


def _render_findings_section(
    findings: tuple[Finding, ...],
    max_findings_to_render: int,
    total_findings: int,
) -> list[str]:
    lines = ["", "### Top findings"]
    if not findings:
        lines.append("- No findings.")
        return lines
    for finding in findings:
        location = 0 if finding.file_path is None else 1 + int(finding.line_number is not None)
        lines.append(_render_finding_line(finding, location))
    if total_findings > max_findings_to_render:
        lines.append(f"- …and {total_findings - max_findings_to_render} more.")
    return lines


def _render_finding_line(finding: Finding, location_kind: int) -> str:
    location = ""
    if location_kind:
        line_suffix = f":{finding.line_number}" if location_kind == 2 else ""
        location = f" in `{escape_markdown_text(finding.file_path)}{line_suffix}`"
    return f"- `{finding.severity.value}` {escape_markdown_text(finding.title)}{location}"


def _request_json(
    method: str,
    url: str,
    token: str,
    payload: dict[str, object] | None = None,
) -> dict[str, object] | list[dict[str, object]]:
    return github_request_json(method, url, token, payload, user_agent="hol-guard")


def _request_json_with_headers(
    method: str,
    url: str,
    token: str,
    payload: dict[str, object] | None = None,
) -> tuple[dict[str, object] | list[dict[str, object]], str | None]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = Request(url, data=data, method=method)
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("Authorization", f"Bearer {token}")
    request.add_header("User-Agent", "hol-guard")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
        return json.loads(response.read().decode("utf-8")), response.headers.get("Link")


def _find_existing_pr_comment(
    comments: list[dict[str, object]],
) -> dict[str, object] | None:
    for item in comments:
        body = item.get("body")
        if isinstance(body, str) and PR_COMMENT_MARKER in body:
            return item
    return None


def _url_with_query_value(url: str, key: str, value: str) -> str:
    parsed = urlsplit(url)
    query_items = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query_items[key] = value
    return urlunsplit(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            urlencode(query_items),
            parsed.fragment,
        )
    )


def _next_link_url(link_header: str | None) -> str | None:
    if link_header is None or not link_header.strip():
        return None
    for item in link_header.split(","):
        section = item.strip()
        if 'rel="next"' not in section:
            continue
        if not section.startswith("<") or ">" not in section:
            continue
        return section[1 : section.index(">")]
    return None


def _repo_comments_url(
    *,
    api_base_url: str,
    repository: str,
    pull_request_number: int,
) -> str:
    owner, name = repository.split("/", 1)
    encoded_repo = f"{quote(owner, safe='')}/{quote(name, safe='')}"
    return f"{api_base_url.rstrip('/')}/repos/{encoded_repo}/issues/{pull_request_number}/comments"


def _repo_comment_url(
    *,
    api_base_url: str,
    repository: str,
    comment_id: int,
) -> str:
    owner, name = repository.split("/", 1)
    encoded_repo = f"{quote(owner, safe='')}/{quote(name, safe='')}"
    return f"{api_base_url.rstrip('/')}/repos/{encoded_repo}/issues/comments/{comment_id}"


def _parse_comment_result(
    payload: dict[str, object] | list[dict[str, object]],
    *,
    status: str,
) -> GitHubPrCommentResult:
    if not isinstance(payload, dict):
        raise RuntimeError("GitHub comment mutation returned an unexpected response.")
    comment_id = payload.get("id")
    comment_url = payload.get("html_url")
    return GitHubPrCommentResult(
        status=status,
        comment_id=str(comment_id) if isinstance(comment_id, int) else "",
        comment_url=comment_url if isinstance(comment_url, str) else "",
    )
