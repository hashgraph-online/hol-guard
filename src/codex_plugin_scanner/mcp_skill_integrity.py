"""Check content explicitly requested from an MCP skill's originating server."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from typing import TypedDict
from urllib.parse import SplitResult, unquote, urlsplit

from .skill_frontmatter import parse_skill_metadata, skill_field_issue

_SKILL_DIGEST = re.compile(r"sha256:[0-9a-fA-F]{64}")


def skill_origin(name: str, command: list[str], uri: str) -> str:
    binding = json.dumps(["mcp-skill-stdio.v1", name, command, uri], separators=(",", ":"))
    return hashlib.sha256(binding.encode("ascii")).hexdigest()


def skill_cache_hint(result: dict[str, object]) -> tuple[int, str] | None:
    ttl, scope = result.get("ttlMs"), result.get("cacheScope")
    if type(ttl) is not int or not 0 <= ttl < 2**53 or not isinstance(scope, str) or scope not in ("private", "public"):
        return None
    return ttl, scope


@dataclass(frozen=True, slots=True)
class SkillSnapshot:
    origin_sha256: str
    manifest_sha256: str
    file_count: int
    ttl_ms: int
    cache_scope: str

    def to_payload(self) -> dict[str, object]:
        return {
            "originSha256": self.origin_sha256,
            "manifestSha256": self.manifest_sha256,
            "fileCount": self.file_count,
            "ttlMs": self.ttl_ms,
            "cacheScope": self.cache_scope,
        }


_URI_CHARACTERS = re.compile(r"[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")


def _skill_resource_address(value: object) -> SplitResult | None:
    if not isinstance(value, str) or not _URI_CHARACTERS.fullmatch(value) or re.search(r"%(?![0-9a-fA-F]{2})", value):
        return None
    try:
        address = urlsplit(value)
    except ValueError:
        return None
    return address if address.scheme and (address.netloc or address.path) else None


def _skill_path(address: SplitResult) -> tuple[str, ...] | None:
    if not address.path or re.search(r"[\[\]]", address.path + address.query + address.fragment):
        return None
    try:
        parts = tuple(unquote(part, errors="strict") for part in address.path.split("/"))
    except UnicodeDecodeError:
        return None
    if any(part in {".", ".."} or re.search(r"[/\\\x00-\x1f\x7f]", part) for part in parts):
        return None
    return parts if parts[-1] and all(parts[1:]) else None


def has_skill_manifest(skill: object) -> bool:
    if not isinstance(skill, dict):
        return False
    uri = skill.get("uri")
    address = _skill_resource_address(uri)
    if address is None:
        return False
    path = _skill_path(address)
    frontmatter = skill.get("frontmatter")
    if path is None or path[-1] != "SKILL.md" or not isinstance(frontmatter, dict):
        return False
    directory = path[:-1]
    directory_name = directory[-1] if directory and directory[-1] else address.netloc
    if skill_field_issue(frontmatter, directory_name) is not None:
        return False
    resources = skill.get("resources")
    if resources == "dynamic":
        return True
    if not isinstance(resources, list):
        return False
    seen_uris: set[str] = set()
    for resource in resources:
        if not isinstance(resource, dict):
            return False
        resource_uri, digest, size = resource.get("uri"), resource.get("digest"), resource.get("size")
        if not isinstance(resource_uri, str) or resource_uri in seen_uris:
            return False
        resource_address = _skill_resource_address(resource_uri)
        if resource_address is None or (resource_address.scheme, resource_address.netloc) != (
            address.scheme,
            address.netloc,
        ):
            return False
        resource_path = _skill_path(resource_address)
        if (
            resource_path is None
            or len(resource_path) <= len(directory)
            or resource_path[: len(directory)] != directory
        ):
            return False
        if not isinstance(digest, str) or not _SKILL_DIGEST.fullmatch(digest) or type(size) is not int or size < 0:
            return False
        seen_uris.add(resource_uri)
    return uri in seen_uris


def agrees_with_catalog(replies: dict[int, dict[str, object]], requests: list[int], selection: int) -> bool:
    """Compare already validated list and get results for the selected URI only."""
    result = replies[selection]["result"]
    assert isinstance(result, dict)
    selected = result["skill"]
    for request in requests:
        page = replies[request]["result"]
        assert isinstance(page, dict)
        for entry in page["skills"]:
            if entry["uri"] != selected["uri"]:
                continue
            if not _same_metadata(entry["frontmatter"], selected["frontmatter"]):
                return False
            if entry["resources"] == "dynamic":
                return True
            return _manifest_files(entry["resources"]) == _manifest_files(selected["resources"])
    # Direct lookups can address a skill omitted from the catalog.
    return True


class _ManifestFile(TypedDict):
    uri: str
    digest: str
    size: int


def _manifest_files(files: list[_ManifestFile]) -> dict[str, tuple[str, int]]:
    return {item["uri"]: (item["digest"].lower(), item["size"]) for item in files}


def is_mcp_skill_uri(value: object) -> bool:
    address = _skill_resource_address(value)
    path = _skill_path(address) if address is not None else None
    return path is not None and path[-1] == "SKILL.md"


def _same_metadata(actual: object, expected: object) -> bool:
    if type(actual) is not type(expected):
        return False
    if isinstance(actual, dict) and isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            _same_metadata(actual[key], value) for key, value in expected.items()
        )
    if isinstance(actual, list) and isinstance(expected, list):
        return len(actual) == len(expected) and all(_same_metadata(a, b) for a, b in zip(actual, expected, strict=True))
    return actual == expected


@dataclass(frozen=True, slots=True)
class SkillFile:
    uri: str
    digest: str
    size: int

    def matches(self, response: dict[str, object], *, frontmatter: dict[str, object] | None) -> bool:
        result = response.get("result")
        if "error" in response or not isinstance(result, dict) or result.get("resultType") != "complete":
            return False
        if "nextCursor" in result:
            return False
        contents = result.get("contents")
        if not isinstance(contents, list) or len(contents) != 1 or not isinstance(contents[0], dict):
            return False
        item = contents[0]
        if item.get("uri") != self.uri or ("text" in item) == ("blob" in item):
            return False
        text, blob = item.get("text"), item.get("blob")
        try:
            if isinstance(text, str):
                data = text.encode("utf-8")
            elif isinstance(blob, str):
                data = base64.b64decode(blob, validate=True)
            else:
                return False
            if len(data) != self.size or f"sha256:{hashlib.sha256(data).hexdigest()}" != self.digest.lower():
                return False
            if frontmatter is None:
                return True
            parsed = parse_skill_metadata(data.decode("utf-8"), verify=True)
            return _same_metadata(parsed, frontmatter)
        except (binascii.Error, RecursionError, TypeError, ValueError):
            return False
