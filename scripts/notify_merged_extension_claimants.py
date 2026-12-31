#!/usr/bin/env python3
"""Notify newly authorized HOL Guard extension publishers after a merged PR."""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_helper_dir = str(Path(__file__).resolve().parent)
sys.path.insert(0, _helper_dir)
try:
    from extension_claim_authority import ClaimProvenanceError as ClaimProvenanceError
    from extension_claim_authority import accepted_claimant_ids as verified_claimant_ids
    from extension_claim_authority import external_contribution
    from extension_claim_notice_event import event_lines
    from extension_claim_notice_trial import trial_lines
finally:
    sys.path.remove(_helper_dir)

LINKEDIN_RE = re.compile(r"^https://(?:www\.)?linkedin\.com/(?:in|company)/[A-Za-z0-9][A-Za-z0-9-]{1,99}/?$")
X_RE = re.compile(r"^https://(?:www\.)?(?:x\.com|twitter\.com)/[A-Za-z0-9_]{1,15}/?$")
CONTRIBUTOR_PROFILE_FIELDS = frozenset({"description", "organization", "website", "linkedin", "x"})
MARKER = "<!-- hol-extension-claim-notice:v1 -->"
GUIDANCE_MARKER = "<!-- hol-extension-claim-guidance:v1 -->"
DEFAULT_STUDIO_URL = "https://hol.org/guard/extension-studio"
NOTICE_SOURCE_SURFACE = "github_claim_notice"
PORTAL_READINESS_URL_ENV = "GUARD_EXTENSION_PORTAL_READINESS_URL"
LISTING_PREFIX = "contributions/extension-listings/"
# Typed readiness reasons for the read-only/dry-run readiness artifact. A
# successful or skipped Actions run is not a delivered invitation; every
# non-eligible outcome must carry exactly one of these reasons.
READYNESS_REASONS = frozenset(
    {
        "no_mapping",
        "not_merged",
        "source_not_current",
        "portal_not_ready",
        "already_notified",
        "eligible_for_notice",
        "provider_unavailable",
    }
)
CONTRIBUTION_PREFIXES = (
    "contributions/extensions/",
    "contributions/command-sources/",
    "contributions/mcp-servers/",
)
EXTENSION_ID_RE = re.compile(r"^(?:command|mcp)\.[a-z0-9]+(?:[.-][a-z0-9]+)*$")
TAG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
GITHUB_ID_RE = re.compile(r"^[1-9][0-9]{0,19}$")
GITHUB_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,98}[A-Za-z0-9])?$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
TRUSTED_NOTICE_ACTOR_ID = 41898282
MAX_LISTING_BYTES = 16_384
MAX_GITHUB_RESPONSE_BYTES = 8 * 1024 * 1024
LISTING_SCHEMA_V1 = "guard.extension-listing.v1"
LISTING_SCHEMA_V2 = "guard.extension-listing.v2"
LISTING_SCHEMA_V3 = "guard.extension-listing.v3"
LISTING_REQUIRED_KEYS = frozenset({"schemaVersion", "extensionId", "tagline", "category", "limitations"})
LISTING_ALLOWED_KEYS = LISTING_REQUIRED_KEYS | frozenset({"documentationUrl", "tags", "maintainerGithubIds"})
LISTING_V2_REQUIRED_KEYS = LISTING_REQUIRED_KEYS | frozenset(
    {"summary", "contributors", "originalContributions", "upstream"}
)
LISTING_V2_ALLOWED_KEYS = LISTING_V2_REQUIRED_KEYS | frozenset({"documentationUrl", "tags", "maintainerGithubIds"})
LISTING_V3_REQUIRED_KEYS = LISTING_V2_REQUIRED_KEYS | frozenset({"icon"})
LISTING_V3_ALLOWED_KEYS = LISTING_V3_REQUIRED_KEYS | frozenset({"documentationUrl", "tags", "maintainerGithubIds"})
LISTING_CATEGORIES = frozenset(
    {
        "core-safety",
        "cloud-infrastructure",
        "data-resilience",
        "delivery-remote",
        "managed-services",
        "package-supply-chain",
        "specialized-tools",
        "other",
    }
)
LISTING_V2_CATEGORIES = LISTING_CATEGORIES | frozenset({"browser-web"})
CONTRIBUTOR_ROLES = frozenset({"author", "co-author", "reviewer", "maintainer"})
ORIGINAL_CONTRIBUTION_KINDS = frozenset({"pull-request", "issue", "commit", "discussion"})


class ClaimNoticeError(RuntimeError):
    """Raised when claim-notice provenance cannot be established safely."""


class GitHubApiError(ClaimNoticeError):
    """A provider failure must remain retryable rather than look like no work."""


@dataclass(frozen=True)
class NoticeItem:
    extension_id: str
    identities: tuple[tuple[str, str | None], ...]


@dataclass(frozen=True)
class ExtensionReadiness:
    """Typed per-extension notice readiness for the read-only artifact."""

    extension_id: str
    status: str
    notified_ids: tuple[str, ...] = ()
    missing_mapping: bool = False


class GitHubApi:
    """Small GitHub REST client used by the post-merge workflow."""

    def __init__(self, token: str, repo: str, *, source_root: Path | None = None) -> None:
        if not token:
            raise ClaimNoticeError("GitHub token is required")
        if not REPO_RE.fullmatch(repo):
            raise ClaimNoticeError("repository must use owner/name form")
        self.token = token
        self.repo = repo
        self.base_url = f"https://api.github.com/repos/{repo}"
        self.source_root = source_root
        self._immutable_reads: dict[str, Any] = {}

    def _request(
        self,
        url: str,
        *,
        method: str = "GET",
        payload: Any | None = None,
        read_only: bool = False,
    ) -> Any:
        if read_only and not (
            method == "POST"
            and url == "https://api.github.com/graphql"
            and isinstance(payload, dict)
            and isinstance(payload.get("query"), str)
            and re.match(r"^\s*query\b", payload["query"])
        ):
            raise ClaimNoticeError("Read-only retries require a GraphQL query")
        retryable = method == "GET" or read_only
        immutable = method == "GET" and bool(re.search(r"/commits/[a-f0-9]{40}(?:[?]|$)", url))
        if immutable and url in self._immutable_reads:
            return self._immutable_reads[url]
        body = None
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "User-Agent": "hol-guard-extension-claim-notice/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, headers=headers, method=method, data=body)
        for attempt in range(3):
            try:
                with urllib.request.urlopen(request, timeout=20) as response:
                    raw = response.read(MAX_GITHUB_RESPONSE_BYTES + 1)
                break
            except urllib.error.HTTPError as error:
                detail = error.read(300).decode("utf-8", errors="replace")
                if retryable and error.code in {429, 500, 502, 503, 504} and attempt < 2:
                    time.sleep(2**attempt)
                    continue
                raise GitHubApiError(f"GitHub API {error.code} for {url}: {detail}") from error
            except OSError as error:
                if retryable and attempt < 2:
                    time.sleep(2**attempt)
                    continue
                raise GitHubApiError(f"GitHub API request failed for {url}: {error}") from error
        if len(raw) > MAX_GITHUB_RESPONSE_BYTES:
            raise GitHubApiError("GitHub API response exceeds the byte limit")
        if not raw:
            return None
        try:
            data = json.loads(raw.decode("utf-8"))
            if immutable:
                self._immutable_reads[url] = data
            return data
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise GitHubApiError(f"GitHub API returned invalid JSON for {url}") from error

    def repo_metadata(self) -> dict[str, Any]:
        data = self._request(self.base_url)
        if not isinstance(data, dict):
            raise GitHubApiError("repository metadata response is invalid")
        return data

    def pull_request(self, number: int) -> dict[str, Any]:
        data = self._request(f"{self.base_url}/pulls/{number}")
        if not isinstance(data, dict):
            raise GitHubApiError("pull request response is invalid")
        return data

    def pull_request_files(self, number: int) -> list[dict[str, Any]]:
        files: list[dict[str, Any]] = []
        for page in range(1, 31):
            data = self._request(f"{self.base_url}/pulls/{number}/files?per_page=100&page={page}")
            if not isinstance(data, list):
                raise GitHubApiError("pull request files response is invalid")
            files.extend(item for item in data if isinstance(item, dict))
            if len(data) < 100:
                return files
        raise ClaimNoticeError("pull request changes exceed the supported 3000-file bound")

    def compare(self, base: str, head: str) -> dict[str, Any]:
        data = self._request(f"{self.base_url}/compare/{base}...{head}")
        if not isinstance(data, dict):
            raise GitHubApiError("compare response is invalid")
        return data

    def file_json(self, path: str, ref: str, *, missing_ok: bool = False) -> dict[str, Any] | None:
        encoded_path = urllib.parse.quote(path, safe="/")
        url = f"{self.base_url}/contents/{encoded_path}?ref={urllib.parse.quote(ref, safe='')}"
        try:
            data = self._request(url)
        except ClaimNoticeError as error:
            if missing_ok and "GitHub API 404" in str(error):
                return None
            raise
        if not isinstance(data, dict) or data.get("encoding") != "base64" or not isinstance(data.get("content"), str):
            raise GitHubApiError(f"repository file response is invalid for {path}@{ref}")
        try:
            decoded = base64.b64decode(data["content"], validate=False).decode("utf-8")
            parsed = json.loads(decoded)
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ClaimNoticeError(f"repository file is not valid UTF-8 JSON: {path}@{ref}") from error
        if not isinstance(parsed, dict):
            raise ClaimNoticeError(f"repository file must contain a JSON object: {path}@{ref}")
        return parsed

    def file_exists(self, path: str, ref: str) -> bool:
        return self.file_json(path, ref, missing_ok=True) is not None

    def comments(self, number: int) -> list[dict[str, Any]]:
        comments: list[dict[str, Any]] = []
        for page in range(1, 11):
            data = self._request(f"{self.base_url}/issues/{number}/comments?per_page=100&page={page}")
            if not isinstance(data, list):
                raise GitHubApiError("pull request comments response is invalid")
            comments.extend(item for item in data if isinstance(item, dict))
            if len(data) < 100:
                return comments
        raise ClaimNoticeError("pull request comments exceed the supported 1000-comment bound")

    def user_login(self, account_id: str) -> str | None:
        url = f"https://api.github.com/user/{urllib.parse.quote(account_id, safe='')}"
        try:
            data = self._request(url)
        except ClaimNoticeError as error:
            if "GitHub API 404" in str(error):
                return None
            raise
        login = data.get("login") if isinstance(data, dict) else None
        return login if isinstance(login, str) and login else None

    def post_comment(self, number: int, body: str) -> None:
        self._request(f"{self.base_url}/issues/{number}/comments", method="POST", payload={"body": body})

    def update_comment(self, comment_id: int, body: str) -> None:
        if comment_id <= 0:
            raise ClaimNoticeError("claim notice comment ID is invalid")
        self._request(f"{self.base_url}/issues/comments/{comment_id}", method="PATCH", payload={"body": body})


def _extension_id_from_path(path: str, prefix: str) -> str | None:
    if not path.startswith(prefix) or not path.endswith(".json"):
        return None
    name = path[len(prefix) : -5]
    if "/" in name or not EXTENSION_ID_RE.fullmatch(name):
        return None
    return name


def _extension_change(path: object) -> tuple[str, str] | None:
    if not isinstance(path, str):
        return None
    listing_id = _extension_id_from_path(path, LISTING_PREFIX)
    if listing_id:
        return "listing", listing_id
    for prefix in CONTRIBUTION_PREFIXES:
        contribution_id = _extension_id_from_path(path, prefix)
        if contribution_id:
            return "contribution", contribution_id
    return None


def changed_extension_ids(files: list[dict[str, Any]]) -> tuple[set[str], set[str], set[str]]:
    """Return contribution, listing, and rename-affected extension IDs."""
    contributions: set[str] = set()
    listings: set[str] = set()
    renamed: set[str] = set()
    for item in files:
        status = item.get("status")
        if status == "removed":
            continue
        current = _extension_change(item.get("filename"))
        if current:
            kind, extension_id = current
            (listings if kind == "listing" else contributions).add(extension_id)
        if status != "renamed":
            continue
        for path in (item.get("filename"), item.get("previous_filename")):
            renamed_change = _extension_change(path)
            if renamed_change:
                renamed.add(renamed_change[1])
    return contributions, listings, renamed


def _plain_text(value: object, *, minimum: int, maximum: int, field: str) -> str:
    if (
        not isinstance(value, str)
        or not minimum <= len(value) <= maximum
        or value != value.strip()
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise ClaimNoticeError(f"listing {field} does not match the canonical plain-text contract")
    return value


def _public_https(value: object) -> None:
    value = _plain_text(value, minimum=10, maximum=1024, field="documentationUrl")
    try:
        parsed = urllib.parse.urlsplit(value)
        host = parsed.hostname
        if (
            parsed.scheme != "https"
            or not host
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port not in (None, 443)
            or host.lower() in {"localhost", "localhost.localdomain"}
            or host.lower().endswith((".localhost", ".local", ".internal"))
            or "\\" in value
        ):
            raise ValueError("non-public reference")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if "." not in host or host.endswith("."):
                raise ValueError("non-public host") from None
        else:
            raise ValueError("literal IP")
    except ValueError as error:
        raise ClaimNoticeError("listing documentationUrl must use public HTTPS without credentials") from error


def _public_reference(value: object, *, field: str) -> None:
    try:
        _public_https(value)
    except ClaimNoticeError as error:
        raise ClaimNoticeError(f"listing {field} must use public HTTPS without credentials") from error


def _validate_contributor_profile(profile: object, extension_id: str) -> None:
    """Presentation only. Profile contents are not claimant input."""

    if not isinstance(profile, dict) or not profile or not frozenset(profile) <= CONTRIBUTOR_PROFILE_FIELDS:
        raise ClaimNoticeError(f"{extension_id}: contributor profile fields do not match the canonical schema")
    for field in ("description", "organization"):
        if field in profile:
            maximum = 280 if field == "description" else 80
            minimum = 12 if field == "description" else 2
            _plain_text(profile[field], minimum=minimum, maximum=maximum, field=f"contributors.profile.{field}")
    website = _profile_link(profile, "website", extension_id)
    if website is not None:
        _public_reference(website, field="contributors.profile.website")
    linkedin = _profile_link(profile, "linkedin", extension_id)
    if linkedin is not None:
        if LINKEDIN_RE.fullmatch(linkedin) is None:
            raise ClaimNoticeError(f"{extension_id}: contributor LinkedIn link is invalid")
        _public_reference(linkedin, field="contributors.profile.linkedin")
    x_url = _profile_link(profile, "x", extension_id)
    if x_url is not None:
        if X_RE.fullmatch(x_url) is None:
            raise ClaimNoticeError(f"{extension_id}: contributor X link is invalid")
        _public_reference(x_url, field="contributors.profile.x")


def _profile_link(profile: dict[str, Any], field: str, extension_id: str) -> str | None:
    if field not in profile:
        return None
    value = profile[field]
    if not isinstance(value, str):
        raise ClaimNoticeError(f"{extension_id}: contributor profile fields do not match the canonical schema")
    return value


def _validate_v2_credit_fields(listing: dict[str, Any], extension_id: str) -> None:
    _plain_text(listing["summary"], minimum=20, maximum=2048, field="summary")

    contributors = listing["contributors"]
    if not isinstance(contributors, list) or len(contributors) > 8:
        raise ClaimNoticeError(f"{extension_id}: contributors must be an array of at most eight entries")
    contributor_ids: set[str] = set()
    for contributor in contributors:
        if (
            not isinstance(contributor, dict)
            or not {"githubId", "githubLogin", "roles"} <= frozenset(contributor)
            or not frozenset(contributor)
            <= {
                "githubId",
                "githubLogin",
                "roles",
                "profile",
            }
        ):
            raise ClaimNoticeError(f"{extension_id}: contributor fields do not match the canonical schema")
        if "profile" in contributor:
            _validate_contributor_profile(contributor["profile"], extension_id)
        github_id = contributor["githubId"]
        if not isinstance(github_id, str) or not GITHUB_ID_RE.fullmatch(github_id):
            raise ClaimNoticeError(f"{extension_id}: contributor GitHub ID is invalid")
        if github_id in contributor_ids:
            raise ClaimNoticeError(f"{extension_id}: contributor GitHub IDs must be unique")
        contributor_ids.add(github_id)
        github_login = _plain_text(contributor["githubLogin"], minimum=1, maximum=100, field="contributors.githubLogin")
        if not GITHUB_LOGIN_RE.fullmatch(github_login):
            raise ClaimNoticeError(f"{extension_id}: contributor GitHub login is invalid")
        roles = contributor["roles"]
        if not isinstance(roles, list) or not 1 <= len(roles) <= 3:
            raise ClaimNoticeError(f"{extension_id}: contributor roles are invalid")
        if any(not isinstance(role, str) or role not in CONTRIBUTOR_ROLES for role in roles):
            raise ClaimNoticeError(f"{extension_id}: contributor roles are invalid")
        if len(set(roles)) != len(roles):
            raise ClaimNoticeError(f"{extension_id}: contributor roles must be unique")

    references = listing["originalContributions"]
    if not isinstance(references, list) or len(references) > 8:
        raise ClaimNoticeError(f"{extension_id}: original contribution references are invalid")
    reference_urls: set[str] = set()
    for reference in references:
        if not isinstance(reference, dict) or frozenset(reference) != {"kind", "url"}:
            raise ClaimNoticeError(f"{extension_id}: original contribution fields do not match the canonical schema")
        if reference["kind"] not in ORIGINAL_CONTRIBUTION_KINDS:
            raise ClaimNoticeError(f"{extension_id}: original contribution kind is invalid")
        url = reference["url"]
        _public_reference(url, field="originalContributions.url")
        if not isinstance(url, str):  # Static narrowing after _public_https validates the value.
            raise ClaimNoticeError(f"{extension_id}: original contribution URL is invalid")
        if url in reference_urls:
            raise ClaimNoticeError(f"{extension_id}: original contribution URLs must be unique")
        reference_urls.add(url)

    upstream = listing["upstream"]
    if upstream is None:
        return
    if not isinstance(upstream, dict) or frozenset(upstream) != {"name", "url"}:
        raise ClaimNoticeError(f"{extension_id}: upstream fields do not match the canonical schema")
    _plain_text(upstream["name"], minimum=2, maximum=160, field="upstream.name")
    _public_reference(upstream["url"], field="upstream.url")


def accepted_github_ids(listing: dict[str, Any], extension_id: str) -> tuple[str, ...]:
    """Validate the complete listing contract, then return its reviewed claimant IDs."""
    keys = frozenset(listing)
    schema_version = listing.get("schemaVersion")
    if schema_version == LISTING_SCHEMA_V1:
        required_keys = LISTING_REQUIRED_KEYS
        allowed_keys = LISTING_ALLOWED_KEYS
        categories = LISTING_CATEGORIES
    elif schema_version == LISTING_SCHEMA_V2:
        required_keys = LISTING_V2_REQUIRED_KEYS
        allowed_keys = LISTING_V2_ALLOWED_KEYS
        categories = LISTING_V2_CATEGORIES
    elif schema_version == LISTING_SCHEMA_V3:
        required_keys = LISTING_V3_REQUIRED_KEYS
        allowed_keys = LISTING_V3_ALLOWED_KEYS
        categories = LISTING_V2_CATEGORIES
    else:
        raise ClaimNoticeError(f"{extension_id}: unsupported extension listing schema")
    if not keys.issuperset(required_keys) or not keys.issubset(allowed_keys):
        raise ClaimNoticeError(f"{extension_id}: listing fields do not match the canonical schema")
    listed_id = listing.get("extensionId")
    if (
        listed_id != extension_id
        or not isinstance(listed_id, str)
        or len(listed_id) > 256
        or not EXTENSION_ID_RE.fullmatch(listed_id)
    ):
        raise ClaimNoticeError(f"{extension_id}: listing identity does not match its path")
    _plain_text(listing.get("tagline"), minimum=10, maximum=140, field="tagline")
    if listing.get("category") not in categories:
        raise ClaimNoticeError(f"{extension_id}: listing category is invalid")

    limitations = listing.get("limitations")
    if not isinstance(limitations, list) or not 1 <= len(limitations) <= 8:
        raise ClaimNoticeError(f"{extension_id}: listing limitations are invalid")
    checked_limitations = [_plain_text(value, minimum=10, maximum=400, field="limitations") for value in limitations]
    if len(set(checked_limitations)) != len(checked_limitations):
        raise ClaimNoticeError(f"{extension_id}: listing limitations must be unique")

    if "documentationUrl" in listing:
        _public_https(listing["documentationUrl"])
    if "tags" in listing:
        tags = listing["tags"]
        if not isinstance(tags, list) or len(tags) > 8:
            raise ClaimNoticeError(f"{extension_id}: listing tags are invalid")
        if any(not isinstance(tag, str) or not 2 <= len(tag) <= 30 or not TAG_RE.fullmatch(tag) for tag in tags):
            raise ClaimNoticeError(f"{extension_id}: listing tags are invalid")
        if len(set(tags)) != len(tags):
            raise ClaimNoticeError(f"{extension_id}: listing tags must be unique")

    if schema_version == LISTING_SCHEMA_V3:
        icon = listing["icon"]
        if not isinstance(icon, dict) or frozenset(icon) != {"url", "alt"}:
            raise ClaimNoticeError(f"{extension_id}: icon fields do not match the canonical schema")
        _public_reference(icon["url"], field="icon.url")
        _plain_text(icon["alt"], minimum=1, maximum=120, field="icon.alt")

    if schema_version in {LISTING_SCHEMA_V2, LISTING_SCHEMA_V3}:
        _validate_v2_credit_fields(listing, extension_id)

    values = listing.get("maintainerGithubIds", [])
    if not isinstance(values, list) or len(values) > 8:
        raise ClaimNoticeError(f"{extension_id}: maintainerGithubIds must be an array of at most eight IDs")
    if any(not isinstance(value, str) or not GITHUB_ID_RE.fullmatch(value) for value in values):
        raise ClaimNoticeError(f"{extension_id}: maintainerGithubIds contains an invalid numeric GitHub ID")
    if len(set(values)) != len(values):
        raise ClaimNoticeError(f"{extension_id}: maintainerGithubIds must be unique")

    try:
        encoded = json.dumps(
            listing,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode()
    except (TypeError, ValueError) as error:
        raise ClaimNoticeError(f"{extension_id}: listing cannot be canonically serialized") from error
    if len(encoded) > MAX_LISTING_BYTES:
        raise ClaimNoticeError(f"{extension_id}: listing exceeds the canonical byte budget")
    return tuple(values)


def contribution_path(extension_id: str) -> str:
    if extension_id.startswith("command."):
        return f"contributions/extensions/{extension_id}.json"
    if extension_id.startswith("mcp."):
        return f"contributions/mcp-servers/{extension_id}.json"
    raise ClaimNoticeError(f"unsupported extension ID: {extension_id}")


def contribution_paths(extension_id: str) -> tuple[str, ...]:
    """Every authored file that establishes a native contribution.

    A command extension is contributed as its canonical source; the descriptor
    under ``contributions/extensions/`` is generated on main after merge, so
    either file proves the contribution exists at a revision.
    """
    paths = (contribution_path(extension_id),)
    if extension_id.startswith("command."):
        paths += (f"contributions/command-sources/{extension_id}.json",)
    return paths


def contribution_exists(client: GitHubApi, extension_id: str, ref: str) -> bool:
    return any(client.file_exists(path, ref) for path in contribution_paths(extension_id))


def accepted_claimant_ids(
    client: GitHubApi, extension_id: str, ref: str, listing: dict[str, Any] | None
) -> tuple[str, ...]:
    return verified_claimant_ids(
        client,
        extension_id,
        ref,
        listing,
        validate_listing=accepted_github_ids,
        contribution_paths=contribution_paths,
    )


def build_comment(items: list[NoticeItem], studio_url: str) -> str:
    lines = [
        MARKER,
        "Your HOL Guard extension contribution is merged. Claim your publisher page in Extension Studio.",
        "",
        "## Claim your extension",
        "",
    ]
    for item in items:
        # Canonical claim intent plus allowlisted attribution. The portal parser
        # supports `claim=<id>` and `source_surface=github_claim_notice`; legacy
        # `?extension=<id>` links continue to resolve as manage intents.
        intent = {"claim": item.extension_id, "source_surface": NOTICE_SOURCE_SURFACE}
        link = f"{studio_url}?{urllib.parse.urlencode(intent)}"
        identities = [f"@{login}" if login else f"GitHub ID `{account_id}`" for account_id, login in item.identities]
        identity_text = ", ".join(identities) if identities else "accepted maintainer identity"
        lines.append(f"- [Claim `{item.extension_id}` in Extension Studio]({link}) — {identity_text}")
    lines.extend(
        [
            "",
            (
                "Open your link and continue with GitHub using an account named above. "
                "Claiming creates a public publisher page that credits your GitHub account."
            ),
            *event_lines(),
            "",
            (
                "After claiming, Extension Studio lets you shape a launch story, prepare a setup guide "
                "and blog content, and use the verified publisher badge toolkit. "
                "Submit launch content for review when ready; claiming alone does not publish it."
            ),
            "",
            (
                "Contributor perk: verified extension publishers who connect an installed HOL Guard "
                "(`pipx install hol-guard`, see the [HOL Guard setup guide](https://hol.org/guard/install)) "
                "unlock a 7-day free HOL Gold contributor trial after their first local check, "
                "alongside their free verified publisher profile and README badge."
            ),
        ]
    )
    lines.extend(trial_lines(item.extension_id for item in items))
    lines.extend(
        [
            "",
            (
                "Claim verification re-reads canonical `main` and checks the accepted numeric GitHub ID "
                "before granting publisher access. The publisher profile is separate from runtime trust, "
                "activation, or upstream ownership."
            ),
        ]
    )
    return "\n".join(lines)


def build_withdrawn_comment() -> str:
    """Remove obsolete claim links when current reviewed authority no longer permits them."""
    return "\n".join(
        [
            MARKER,
            "This extension claim invitation is no longer current.",
            "",
            (
                "The accepted publisher mapping or native contribution has changed since this notice was posted. "
                "Claim access is checked against canonical `main`; this comment no longer provides a claim link."
            ),
        ]
    )


def _resolve_identities(client: GitHubApi, github_ids: tuple[str, ...]) -> tuple[tuple[str, str | None], ...]:
    return tuple((account_id, client.user_login(account_id)) for account_id in github_ids)


def has_trusted_marker(comments: list[dict[str, Any]], marker: str) -> bool:
    """Accept markers only from the trusted GitHub Actions identity."""
    for comment in comments:
        if marker not in str(comment.get("body") or ""):
            continue
        user = comment.get("user")
        if isinstance(user, dict) and user.get("id") == TRUSTED_NOTICE_ACTOR_ID and user.get("type") == "Bot":
            return True
    return False


def trusted_notice_comment(comments: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Find a claim notice posted by the trusted GitHub Actions identity."""
    for comment in comments:
        if MARKER not in str(comment.get("body") or ""):
            continue
        user = comment.get("user")
        if isinstance(user, dict) and user.get("id") == TRUSTED_NOTICE_ACTOR_ID and user.get("type") == "Bot":
            return comment
    return None


def has_trusted_notice(comments: list[dict[str, Any]]) -> bool:
    """Return whether the trusted bot already posted a claim notice."""
    return has_trusted_marker(comments, MARKER)


def has_trusted_guidance(comments: list[dict[str, Any]]) -> bool:
    """Ignore contributor-spoofed markers when checking guidance delivery."""
    return has_trusted_marker(comments, GUIDANCE_MARKER)


def build_guidance_comment(extension_ids: list[str]) -> str:
    """Explain the reviewed mapping required before a publisher claim is possible."""
    lines = [
        GUIDANCE_MARKER,
        "The merged extension contribution is available, but its publisher profile cannot yet be claimed.",
        "A separate, maintainer-reviewed publisher listing must name the authorized numeric GitHub ID first:",
        "",
    ]
    lines.extend(
        f"- `{extension_id}`: add `contributions/extension-listings/{extension_id}.json`"
        for extension_id in extension_ids
    )
    lines.extend(
        [
            "",
            (
                "Follow the [publisher metadata guide]"
                "(https://github.com/hashgraph-online/hol-guard/blob/main/"
                "docs/guard/extensions/publisher-metadata.md). "
                "Once that mapping is accepted on `main`, the claim notice will link the authorized account "
                "to Extension Studio. The contribution PR or its author does not grant publisher access by itself."
            ),
        ]
    )
    return "\n".join(lines)


def current_unmapped_contributions(client: GitHubApi, pr_number: int, records: list[ExtensionReadiness]) -> list[str]:
    """Offer guidance only while the exact merged source remains on main without a claim mapping."""
    missing = [entry.extension_id for entry in records if entry.missing_mapping]
    if not missing:
        return []
    default_branch = client.repo_metadata().get("default_branch")
    merge_sha = client.pull_request(pr_number).get("merge_commit_sha")
    if not isinstance(default_branch, str) or not isinstance(merge_sha, str):
        raise ClaimNoticeError("canonical contribution revision is unavailable")
    current: list[str] = []
    for extension_id in missing:
        if not contribution_exists(client, extension_id, merge_sha) or not contribution_exists(
            client, extension_id, default_branch
        ):
            continue
        if not external_contribution(client, extension_id, default_branch):
            continue
        listing_path = f"{LISTING_PREFIX}{extension_id}.json"
        tip_listing = client.file_json(listing_path, default_branch, missing_ok=True)
        if tip_listing is None:
            current.append(extension_id)
            continue
        try:
            mapped_ids = accepted_github_ids(tip_listing, extension_id)
        except ClaimNoticeError:
            print(f"PR #{pr_number}: {extension_id} has an invalid current publisher listing; skipping guidance")
            continue
        if not mapped_ids:
            current.append(extension_id)
    return current


def _plan_notice_items(
    client: GitHubApi,
    pr_number: int,
    *,
    allow_renames: bool = False,
    records: list[ExtensionReadiness] | None = None,
) -> tuple[list[NoticeItem], str, bool]:
    """Compute candidate notice items and the PR-level readiness status.

    Returns eligible notice items, one PR-level typed reason, and whether
    renames were excluded. When ``records`` is provided, one typed
    :class:`ExtensionReadiness` entry is
    appended per considered extension so delayed/backfilled runs can report
    ``no_mapping`` and ``source_not_current`` instead of skipping silently.
    """

    def record(extension_id: str, status: str, ids: tuple[str, ...] = (), *, missing_mapping: bool = False) -> None:
        if records is not None:
            records.append(
                ExtensionReadiness(
                    extension_id=extension_id,
                    status=status,
                    notified_ids=ids,
                    missing_mapping=missing_mapping,
                )
            )

    repo = client.repo_metadata()
    default_branch = repo.get("default_branch")
    if not isinstance(default_branch, str) or not default_branch:
        raise ClaimNoticeError("repository default branch is unavailable")

    pr = client.pull_request(pr_number)
    if not pr.get("merged_at"):
        print(f"PR #{pr_number}: not merged; skipping")
        return [], "not_merged", False
    base = pr.get("base")
    base_ref = base.get("ref") if isinstance(base, dict) else None
    if base_ref != default_branch:
        print(f"PR #{pr_number}: merged into {base_ref!r}, not canonical {default_branch!r}; skipping")
        return [], "not_merged", False
    before_sha = base.get("sha") if isinstance(base, dict) else None
    if not isinstance(before_sha, str) or not SHA_RE.fullmatch(before_sha):
        raise ClaimNoticeError("merged pull request is missing its pre-merge base SHA")
    merge_sha = pr.get("merge_commit_sha")
    if not isinstance(merge_sha, str) or not SHA_RE.fullmatch(merge_sha):
        raise ClaimNoticeError("merged pull request is missing a canonical merge commit SHA")

    baseline_relation = client.compare(before_sha, merge_sha).get("status")
    if baseline_relation not in {"ahead", "identical"}:
        raise ClaimNoticeError("pull request base SHA is not an ancestor of the merged source")
    ancestry = client.compare(merge_sha, default_branch).get("status")
    if ancestry not in {"ahead", "identical"}:
        print(f"PR #{pr_number}: merge commit is no longer on canonical {default_branch}; skipping")
        return [], "source_not_current", False

    contribution_changes, listing_changes, rename_changes = changed_extension_ids(client.pull_request_files(pr_number))
    candidates = contribution_changes | listing_changes
    renames_excluded = bool(rename_changes and not allow_renames)
    if renames_excluded:
        print(f"PR #{pr_number}: rename-affected extensions require explicit maintainer backfill")
        candidates -= rename_changes
    candidates = sorted(candidates)
    if not candidates:
        print(f"PR #{pr_number}: no automatically claimable extension changes; skipping")
        return [], "no_mapping", renames_excluded

    items: list[NoticeItem] = []
    for extension_id in candidates:
        listing_path = f"{LISTING_PREFIX}{extension_id}.json"
        current_listing = client.file_json(listing_path, merge_sha, missing_ok=True)
        merge_ids = accepted_claimant_ids(client, extension_id, merge_sha, current_listing)
        newly_added = extension_id in contribution_changes and not contribution_exists(client, extension_id, before_sha)
        if (
            newly_added
            and not merge_ids
            and current_listing is not None
            and (current_listing.get("maintainerGithubIds") == [])
        ):
            # A historical empty override may have since been removed. Recover
            # only the original author who is accepted by current authority.
            initial_ids = accepted_claimant_ids(client, extension_id, merge_sha, None)
            tip_listing = client.file_json(listing_path, default_branch, missing_ok=True)
            tip_ids = accepted_claimant_ids(client, extension_id, default_branch, tip_listing)
            merge_ids = tuple(account_id for account_id in initial_ids if account_id in tip_ids)
        if not merge_ids:
            newly_added = extension_id in contribution_changes and not contribution_exists(
                client, extension_id, before_sha
            )
            record(extension_id, "no_mapping", missing_mapping=newly_added)
            continue

        if not contribution_exists(client, extension_id, merge_sha):
            raise ClaimNoticeError(f"{extension_id}: authority sidecar exists without a canonical native contribution")
        if not contribution_exists(client, extension_id, default_branch):
            print(f"PR #{pr_number}: {extension_id}: native contribution is absent from canonical {default_branch}")
            record(extension_id, "source_not_current")
            continue
        contribution_existed = contribution_exists(client, extension_id, before_sha)

        if not contribution_existed:
            notify_ids = merge_ids
        elif extension_id in listing_changes:
            if current_listing is None or "maintainerGithubIds" not in current_listing:
                # Automatic initial invitations belong on the introducing PR.
                # Snapshot reconciliation repairs that PR after a metadata fix.
                record(extension_id, "source_not_current")
                continue
            previous_listing = client.file_json(listing_path, before_sha, missing_ok=True)
            previous_ids = accepted_claimant_ids(client, extension_id, before_sha, previous_listing)
            notify_ids = tuple(account_id for account_id in merge_ids if account_id not in previous_ids)
        else:
            notify_ids = ()
        if not notify_ids:
            record(extension_id, "no_mapping")
            continue

        # Current-authority revalidation for delayed/backfilled notices: an old
        # merged sidecar must not re-invite a since-removed identity. Re-read
        # the canonical listing at the default branch tip and intersect.
        tip_listing = client.file_json(listing_path, default_branch, missing_ok=True)
        try:
            tip_ids = accepted_claimant_ids(client, extension_id, default_branch, tip_listing)
        except ClaimNoticeError as error:
            print(f"PR #{pr_number}: {extension_id}: canonical listing is invalid on {default_branch}: {error}")
            record(extension_id, "source_not_current")
            continue
        revalidated = tuple(account_id for account_id in notify_ids if account_id in tip_ids)
        if not revalidated:
            print(
                f"PR #{pr_number}: {extension_id}: no requested identity remains in the current "
                f"accepted set on canonical {default_branch}; skipping"
            )
            record(extension_id, "source_not_current")
            continue
        if revalidated != notify_ids:
            dropped = [account_id for account_id in notify_ids if account_id not in tip_ids]
            print(f"PR #{pr_number}: {extension_id}: identities withdrawn since merge; not invited: {dropped}")
        record(extension_id, "eligible_for_notice", revalidated)
        items.append(
            NoticeItem(
                extension_id=extension_id,
                identities=tuple((account_id, None) for account_id in revalidated),
            )
        )
    return items, "eligible_for_notice", renames_excluded


def resolve_notice_identities(client: GitHubApi, items: list[NoticeItem]) -> list[NoticeItem]:
    """Resolve account handles only when a claim invitation will be delivered."""
    return [
        NoticeItem(
            item.extension_id,
            _resolve_identities(client, tuple(account_id for account_id, _ in item.identities)),
        )
        for item in items
    ]


def collect_notice_items(client: GitHubApi, pr_number: int, *, allow_renames: bool = False) -> list[NoticeItem]:
    items, _, _ = _plan_notice_items(client, pr_number, allow_renames=allow_renames)
    return resolve_notice_identities(client, items)


def portal_readiness(url: str) -> tuple[str, str]:
    """Check a configurable portal projection endpoint without ever faking ready.

    Returns ``(status, detail)`` where status is ``ok``, ``portal_not_ready``
    (reachable but not affirming readiness) or ``provider_unavailable``
    (unreachable). Never raises for expected portal states.
    """

    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "hol-guard-extension-claim-notice/1.0",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            raw = response.read(65_536)
            status_code = getattr(response, "status", 200)
    except urllib.error.HTTPError as error:
        if 500 <= error.code <= 599:
            return "provider_unavailable", f"portal returned HTTP {error.code}"
        return "portal_not_ready", f"portal returned HTTP {error.code}"
    except OSError as error:
        return "provider_unavailable", f"portal unreachable: {error}"
    if status_code != 200:
        return "portal_not_ready", f"portal returned HTTP {status_code}"
    try:
        payload = json.loads(raw.decode("utf-8")) if raw else None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return "portal_not_ready", "portal response is not valid JSON"
    if isinstance(payload, dict) and payload.get("ok") is True:
        return "ok", "portal reports ready"
    return "portal_not_ready", "portal did not affirm readiness"


def readiness_report(
    client: GitHubApi,
    pr_number: int,
    *,
    allow_renames: bool = False,
    portal_readiness_url: str | None = None,
) -> dict[str, object]:
    """Build the read-only notice readiness artifact with typed reasons.

    Reports ``no_mapping``, ``not_merged``, ``source_not_current``,
    ``portal_not_ready``, ``already_notified``, ``eligible_for_notice`` and
    ``provider_unavailable`` distinctly. This report never posts and never
    grants authority; a configured portal endpoint that is unreachable keeps
    every entry ``portal_not_ready``/``provider_unavailable`` — never ready.
    """

    entries: list[dict[str, object]] = []
    portal_status = "not_configured"
    portal_detail = "portal readiness endpoint is not configured"
    if portal_readiness_url:
        portal_status, portal_detail = portal_readiness(portal_readiness_url)
    try:
        already = has_trusted_notice(client.comments(pr_number))
        records: list[ExtensionReadiness] = []
        items, pr_reason, _ = _plan_notice_items(client, pr_number, allow_renames=allow_renames, records=records)
    except ClaimNoticeError as error:
        if "GitHub API" in str(error):
            return {
                "schemaVersion": "guard.extension-claim-notice-readiness.v1",
                "pr": pr_number,
                "prStatus": "provider_unavailable",
                "detail": str(error)[:300],
                "entries": [],
            }
        raise
    _ = items
    for item in records:
        status = item.status
        if already:
            status = "already_notified"
        elif portal_status == "provider_unavailable":
            status = "provider_unavailable"
        elif status == "eligible_for_notice" and portal_status != "ok":
            status = "portal_not_ready"
        entries.append(
            {
                "extensionId": item.extension_id,
                "status": status,
                "notifiedIds": list(item.notified_ids),
            }
        )
    # The PR-level status must agree with the per-extension entries: it may
    # only report ``eligible_for_notice`` when at least one entry is eligible
    # and the portal check affirmed readiness (or was never configured for a
    # PR that produced no entries at all).
    if already:
        pr_status = "already_notified"
    elif portal_status == "provider_unavailable":
        pr_status = "provider_unavailable"
    elif entries:
        eligible = any(entry["status"] == "eligible_for_notice" for entry in entries)
        if not eligible:
            statuses = [str(entry["status"]) for entry in entries]
            distinct = sorted(set(statuses))
            pr_status = distinct[0] if len(distinct) == 1 else statuses[0]
        elif portal_status != "ok":
            pr_status = "portal_not_ready"
        else:
            pr_status = "eligible_for_notice"
    else:
        # No extension entries: the PR-level reason from the planner
        # (not_merged / source_not_current / no_mapping) stands on its own.
        pr_status = pr_reason
    return {
        "schemaVersion": "guard.extension-claim-notice-readiness.v1",
        "pr": pr_number,
        "prStatus": pr_status,
        "portalStatus": portal_status,
        "portalDetail": portal_detail,
        "entries": entries,
    }


def process(
    client: GitHubApi,
    pr_number: int,
    studio_url: str,
    *,
    dry_run: bool = False,
    allow_renames: bool = False,
    portal_readiness_url: str | None = None,
    report_only: bool = False,
    refresh_existing: bool = False,
) -> int:
    if report_only:
        print(
            json.dumps(
                readiness_report(
                    client,
                    pr_number,
                    allow_renames=allow_renames,
                    portal_readiness_url=portal_readiness_url,
                ),
                ensure_ascii=True,
                sort_keys=True,
            )
        )
        return 0
    comments = client.comments(pr_number)
    existing_notice = trusted_notice_comment(comments)
    notice_exists = existing_notice is not None
    if notice_exists and not refresh_existing:
        print(f"PR #{pr_number}: trusted extension claim notice already exists; skipping duplicate")
        return 0
    guidance_exists = has_trusted_guidance(comments)
    records: list[ExtensionReadiness] = []
    items, _, renames_excluded = _plan_notice_items(client, pr_number, allow_renames=allow_renames, records=records)
    unmapped = current_unmapped_contributions(client, pr_number, records)
    portal_blocked = False
    if items and portal_readiness_url:
        portal_status, portal_detail = portal_readiness(portal_readiness_url)
        if portal_status != "ok":
            # An unavailable projection blocks claim invitations, not mapping guidance.
            print(
                f"PR #{pr_number}: portal readiness check failed "
                f"({portal_status}: {portal_detail}); skipping claim notice"
            )
            items = []
            portal_blocked = True
    if unmapped and not guidance_exists:
        body = build_guidance_comment(unmapped)
        if dry_run:
            print(body)
        else:
            client.post_comment(pr_number, body)
            print(f"PR #{pr_number}: posted claim guidance for {len(unmapped)} extension(s)")
    elif guidance_exists:
        print(f"PR #{pr_number}: trusted claim guidance already exists; skipping duplicate")
    if items and (not notice_exists or (refresh_existing and not renames_excluded)):
        body = build_comment(resolve_notice_identities(client, items), studio_url.rstrip("/"))
        if dry_run:
            print(body)
        elif existing_notice is not None:
            comment_id = existing_notice.get("id")
            if type(comment_id) is not int or comment_id <= 0:
                raise ClaimNoticeError("trusted claim notice comment ID is invalid")
            if existing_notice.get("body") == body:
                print(f"PR #{pr_number}: trusted extension claim notice is already current")
            else:
                client.update_comment(comment_id, body)
                print(f"PR #{pr_number}: refreshed Extension Studio claim notice for {len(items)} extension(s)")
        else:
            client.post_comment(pr_number, body)
            print(f"PR #{pr_number}: posted Extension Studio claim notice for {len(items)} extension(s)")
    elif notice_exists:
        print(f"PR #{pr_number}: trusted extension claim notice already exists; skipping duplicate")
    if (
        refresh_existing
        and existing_notice is not None
        and not items
        and not portal_blocked
        and not renames_excluded
        and records
        and all(record.status in {"no_mapping", "source_not_current"} for record in records)
    ):
        body = build_withdrawn_comment()
        if dry_run:
            print(body)
        elif existing_notice.get("body") != body:
            comment_id = existing_notice.get("id")
            if type(comment_id) is not int or comment_id <= 0:
                raise ClaimNoticeError("trusted claim notice comment ID is invalid")
            client.update_comment(comment_id, body)
            print(f"PR #{pr_number}: withdrew obsolete Extension Studio claim links")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--pr-number", type=int, required=True)
    parser.add_argument("--source-root", type=Path, help="Trusted full-history canonical checkout for source proof.")
    parser.add_argument("--studio-url", default=os.environ.get("GUARD_EXTENSION_STUDIO_URL", DEFAULT_STUDIO_URL))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--allow-renames", action="store_true")
    parser.add_argument(
        "--refresh-existing",
        action="store_true",
        help="Update an existing trusted claim notice after rechecking current claim authority.",
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="Print the read-only typed readiness report as JSON and post nothing.",
    )
    parser.add_argument(
        "--portal-readiness-url",
        default=os.environ.get(PORTAL_READINESS_URL_ENV, ""),
        help=(
            'Optional portal projection endpoint returning JSON {"ok": true}. '
            "Unreachable portals keep the run report portal_not_ready/provider_unavailable."
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    try:
        return process(
            GitHubApi(token, args.repo, source_root=args.source_root),
            args.pr_number,
            args.studio_url,
            dry_run=args.dry_run,
            allow_renames=args.allow_renames,
            refresh_existing=args.refresh_existing,
            portal_readiness_url=args.portal_readiness_url or None,
            report_only=args.report,
        )
    except ClaimNoticeError as error:
        print(f"extension claim notice failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
