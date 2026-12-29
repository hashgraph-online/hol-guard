"""Helpers for awesome-list and registry submission workflows."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlparse

from .checks.manifest import load_manifest, load_manifest_text
from .github_request import github_request_json
from .models import GRADE_LABELS, ScanResult
from .path_support import read_text_file_within_root
from .submission_privacy import (
    public_label,
    public_link,
    public_repository,
    public_revision,
    public_scanner_version,
    public_workflow,
)

SUBMISSION_URL_MARKER_PREFIX = "<!-- plugin-scanner-plugin-url: "
LEGACY_SUBMISSION_URL_MARKER_PREFIX = "<!-- codex-plugin-scanner-plugin-url: "
SUBMISSION_URL_MARKER_SUFFIX = " -->"


def _repo_api_path(repo: str) -> str:
    owner, name = repo.split("/", 1)
    return f"{quote(owner, safe='')}/{quote(name, safe='')}"


def expected_github_api_base_url(github_server_url: str = "https://github.com") -> str:
    parsed = urlparse(github_server_url.strip() or "https://github.com")
    if parsed.scheme != "https" or not parsed.netloc:
        return "https://api.github.com"
    if parsed.netloc == "github.com":
        return "https://api.github.com"
    if parsed.netloc.endswith(".ghe.com"):
        return f"https://api.{parsed.netloc}"
    return f"https://{parsed.netloc}/api/v3"


def normalize_github_api_base_url(
    api_base_url: str,
    *,
    github_server_url: str = "https://github.com",
) -> str:
    expected = expected_github_api_base_url(github_server_url)
    candidate = api_base_url.strip() or expected
    parsed = urlparse(candidate)
    expected_parsed = urlparse(expected)
    if parsed.scheme != "https" or not parsed.netloc or parsed.params or parsed.query or parsed.fragment:
        raise ValueError("GITHUB_API_URL must be an HTTPS GitHub API URL.")
    if parsed.netloc != expected_parsed.netloc or parsed.path.rstrip("/") != expected_parsed.path.rstrip("/"):
        if expected == "https://api.github.com":
            raise ValueError('GITHUB_API_URL must match "https://api.github.com"')
        raise ValueError("GITHUB_API_URL must match the configured GitHub server.")
    return expected


@dataclass(frozen=True, slots=True)
class SubmissionMetadata:
    """Resolved metadata for a plugin submission issue."""

    plugin_name: str
    plugin_url: str
    description: str
    author: str
    category: str


@dataclass(frozen=True, slots=True)
class SubmissionIssue:
    """A created or reused submission issue."""

    repo: str
    number: int
    url: str
    created: bool


def _submission_url_marker(plugin_url: str) -> str:
    return f"{SUBMISSION_URL_MARKER_PREFIX}{plugin_url}{SUBMISSION_URL_MARKER_SUFFIX}"


def _legacy_submission_url_marker(plugin_url: str) -> str:
    return f"{LEGACY_SUBMISSION_URL_MARKER_PREFIX}{plugin_url}{SUBMISSION_URL_MARKER_SUFFIX}"


def _parse_submission_issue(
    issue: dict[str, object],
    *,
    repo: str,
    created: bool,
) -> SubmissionIssue:
    number = issue.get("number")
    url = issue.get("html_url")
    if not isinstance(number, int) or not isinstance(url, str) or not url:
        raise RuntimeError("GitHub issue response is missing required fields.")
    return SubmissionIssue(
        repo=repo,
        number=number,
        url=url,
        created=created,
    )


def _request_json(
    method: str,
    url: str,
    token: str,
    payload: dict[str, object] | None = None,
) -> dict[str, object] | list[dict[str, object]]:
    return github_request_json(method, url, token, payload, user_agent="plugin-scanner")


def _manifest_for_submission(plugin_dir: Path, result: ScanResult) -> dict[str, object]:
    resolved_plugin_dir = plugin_dir.resolve()

    def _package_json_for(ecosystem: str | None) -> dict[str, object] | None:
        for package in result.packages:
            if ecosystem is not None and package.ecosystem != ecosystem:
                continue
            if package.manifest_path is None:
                continue
            try:
                package_root = Path(package.root_path).resolve()
            except OSError:
                continue
            if package_root != resolved_plugin_dir:
                continue
            path = Path(package.manifest_path)
            if path.name != "package.json":
                continue
            try:
                loaded = load_manifest_text(read_text_file_within_root(resolved_plugin_dir, path))
            except (OSError, ValueError, UnicodeError):
                continue
            if loaded is not None:
                return loaded
        return None

    manifest = load_manifest(plugin_dir)
    if manifest is not None and any(
        package.ecosystem == "codex" and Path(package.root_path).resolve() == resolved_plugin_dir
        for package in result.packages
    ):
        return manifest
    opencode_manifest = _package_json_for("opencode")
    if opencode_manifest is not None:
        return opencode_manifest
    if manifest is not None:
        return manifest
    return _package_json_for(None) or {}


def _manifest_repository(manifest: dict[str, object]) -> str | None:
    value = manifest.get("repository")
    if isinstance(value, dict):
        value = value.get("url")
    if not isinstance(value, str):
        return None
    url = value.strip()
    if url[:4].lower() == "git+":
        url = url[4:]
    if not url:
        return None
    lowered = url.lower()
    if lowered.startswith("git://github.com/"):
        url = f"https://github.com/{url[len('git://github.com/') :]}"
    elif lowered.startswith("github:"):
        url = f"https://github.com/{url[len('github:') :]}"
    elif url.count("/") == 1 and ":" not in url and not url.startswith("."):
        owner, name = url.split("/", 1)
        if owner and name and all(char.isalnum() or char in "._-" for char in owner + name):
            url = f"https://github.com/{url}"
    return url


def resolve_submission_metadata(
    plugin_dir: Path,
    result: ScanResult,
    *,
    plugin_name: str | None = None,
    plugin_url: str | None = None,
    description: str | None = None,
    author: str | None = None,
    category: str = "Community Plugins",
    github_repository: str | None = None,
    github_server_url: str = "https://github.com",
) -> SubmissionMetadata:
    """Resolve submission fields from overrides, manifest metadata, and GitHub context."""

    manifest = _manifest_for_submission(plugin_dir, result)
    interface = manifest.get("interface") if isinstance(manifest.get("interface"), dict) else {}
    raw_author = manifest.get("author")
    manifest_author_name = (
        raw_author if isinstance(raw_author, str) else raw_author.get("name") if isinstance(raw_author, dict) else None
    )
    interface_map = interface if isinstance(interface, dict) else {}

    repository = public_repository(github_repository)
    owner, _, name = repository.partition("/")
    # Never redirect a rejected destination to a different repository.
    destination = f"{github_server_url.rstrip('/')}/{repository}" if repository else ""
    for candidate in (plugin_url, _manifest_repository(manifest), manifest.get("homepage")):
        if candidate is None or (isinstance(candidate, str) and not candidate.strip()):
            continue
        destination = candidate.strip() if isinstance(candidate, str) else ""
        break
    return SubmissionMetadata(
        plugin_name=public_label(
            plugin_name, interface_map.get("displayName"), manifest.get("name"), name, fallback="Plugin"
        ),
        plugin_url=public_link(destination),
        description=public_label(
            description,
            interface_map.get("shortDescription"),
            manifest.get("description"),
            fallback=f"Scored {result.score} out of 100 with plugin-scanner.",
        ),
        author=public_label(author, interface_map.get("developerName"), manifest_author_name, owner),
        category=public_label(category, fallback="Community Plugins"),
    )


def build_submission_payload(
    metadata: SubmissionMetadata,
    result: ScanResult,
    *,
    source_repository: str,
    source_sha: str = "",
    workflow_url: str = "",
    scanner_version: str = "",
) -> dict[str, object]:
    """Build machine-readable submission metadata for downstream registry automation."""

    repository = public_repository(source_repository)
    return {
        "pluginName": public_label(metadata.plugin_name, fallback="Plugin"),
        "pluginUrl": public_link(metadata.plugin_url),
        "description": public_label(metadata.description),
        "author": public_label(metadata.author),
        "category": public_label(metadata.category, fallback="Community Plugins"),
        "score": result.score,
        "grade": result.grade,
        "gradeLabel": GRADE_LABELS.get(result.grade, "Unknown"),
        "findings": result.severity_counts,
        "sourceRepository": repository,
        "sourceSha": public_revision(source_sha),
        "workflowUrl": public_workflow(workflow_url, repository),
        "scannerVersion": public_scanner_version(scanner_version),
        "timestamp": result.timestamp,
    }


def build_submission_issue_title(metadata: SubmissionMetadata, prefix: str = "[Plugin]") -> str:
    """Build the awesome-list submission issue title."""

    raw_prefix = prefix.strip()
    normalized_prefix = public_label(raw_prefix)
    if raw_prefix.startswith("[") and raw_prefix.endswith("]"):
        normalized_prefix = f"[{public_label(raw_prefix[1:-1], fallback='Plugin')}]"
    name = public_label(metadata.plugin_name, fallback="Plugin")
    return f"{normalized_prefix or '[Plugin]'} {name}"


def build_submission_issue_body(
    metadata: SubmissionMetadata,
    result: ScanResult,
    *,
    payload: dict[str, object],
    workflow_url: str = "",
) -> str:
    """Render a human-readable and machine-readable submission issue body."""

    def field(key: str) -> str:
        value = payload.get(key)
        return value if isinstance(value, str) else ""

    # Rebuild from the scan so an old artifact cannot add fields or override the score.
    payload = build_submission_payload(
        metadata,
        result,
        source_repository=field("sourceRepository"),
        source_sha=field("sourceSha"),
        workflow_url=workflow_url or field("workflowUrl"),
        scanner_version=field("scannerVersion"),
    )
    lines = [
        "## Plugin Submission",
        "",
        _submission_url_marker(field("pluginUrl")),
        "",
        f"- Plugin Name: {field('pluginName')}",
        f"- GitHub Repository URL: {field('pluginUrl')}",
        f"- Description: {field('description')}",
        f"- Author: {field('author')}",
        f"- Category: {field('category')}",
        "",
        "## Scanner Verification",
        "",
        f"- Score: {result.score}/100",
        f"- Grade: {result.grade} - {GRADE_LABELS.get(result.grade, 'Unknown')}",
    ]
    if field("workflowUrl"):
        lines.append(f"- Workflow Run: {field('workflowUrl')}")

    lines += [
        "",
        "## Checklist",
        "",
        "- [ ] Confirm the integration supports the listed AI ecosystem.",
        "- [ ] Check the setup instructions and functionality.",
        "- [ ] Confirm the repository is public.",
        "",
        "## Registry Payload",
        "",
        "```json",
        json.dumps(payload, indent=2),
        "```",
    ]
    return "\n".join(lines)


def find_existing_submission_issue(
    repo: str,
    plugin_url: str,
    token: str,
    *,
    api_base_url: str = "https://api.github.com",
) -> SubmissionIssue | None:
    """Find an existing open submission issue for the same plugin URL."""

    markers = (_submission_url_marker(plugin_url), _legacy_submission_url_marker(plugin_url))
    for marker in markers:
        query = urlencode(
            {
                "q": f'repo:{repo} is:issue is:open "{marker}" in:body',
                "per_page": "10",
            }
        )
        issues = _request_json(
            "GET",
            f"{api_base_url.rstrip('/')}/search/issues?{query}",
            token,
        )
        if not isinstance(issues, dict):
            return None

        items = issues.get("items")
        if not isinstance(items, list):
            return None

        for issue in items:
            if not isinstance(issue, dict):
                continue
            body = str(issue.get("body") or "")
            if issue.get("pull_request") or marker not in body:
                continue
            return _parse_submission_issue(issue, repo=repo, created=False)
    return None


def create_submission_issue(
    repo: str,
    title: str,
    body: str,
    token: str,
    *,
    labels: tuple[str, ...] = (),
    api_base_url: str = "https://api.github.com",
) -> SubmissionIssue:
    """Create a submission issue, retrying without labels when the label set is invalid."""

    encoded_repo = _repo_api_path(repo)
    issue_url = f"{api_base_url.rstrip('/')}/repos/{encoded_repo}/issues"
    payload: dict[str, object] = {"title": title, "body": body}
    cleaned_labels = [label for label in labels if label.strip()]
    if cleaned_labels:
        payload["labels"] = cleaned_labels

    try:
        issue = _request_json("POST", issue_url, token, payload)
    except HTTPError as error:
        if error.code != 422 or "labels" not in payload:
            raise
        issue = _request_json("POST", issue_url, token, {"title": title, "body": body})

    if not isinstance(issue, dict):
        raise RuntimeError("GitHub issue creation returned an unexpected response.")

    return _parse_submission_issue(issue, repo=repo, created=True)
