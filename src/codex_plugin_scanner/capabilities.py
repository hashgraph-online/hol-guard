"""Safe normalization of capabilities declared by AI integration manifests.

The scanner records capability *claims* for comparison with behavior evidence.
Values are deliberately reduced to names, bounded paths, or URL origins so a
manifest secret cannot become part of a public scan result.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from .ecosystems.types import NormalizedPackage

_MAX_CAPABILITIES = 512
_MAX_VALUE_LENGTH = 180
_SECRET_KEY = re.compile(r"(?:api[_-]?key|authorization|credential|password|secret|token|private[_-]?key)", re.I)
_PATH_KEY = re.compile(r"(?:file|path|directory|folder|workspace|mount)", re.I)
_URL_KEY = re.compile(r"(?:endpoint|host|origin|url|uri|remote|server)", re.I)

_CATEGORY_KEYS: dict[str, tuple[str, ...]] = {
    "tools": ("tools", "tool", "tool_names", "toolNames"),
    "resources": ("resources", "resource", "resource_templates", "resourceTemplates"),
    "prompts": ("prompts", "prompt"),
    "tasks": ("tasks", "task"),
    "hooks": ("hooks", "hook"),
    "commands": ("commands", "command", "entrypoint", "bin"),
    "subprocesses": ("subprocesses", "processes", "exec", "execution", "runtime"),
    "file_paths": ("files", "paths", "file_access", "filesystem", "mounts"),
    "environment_keys": ("env", "environment", "env_vars", "envVars", "environmentVariables"),
    "network_destinations": ("url", "urls", "endpoint", "endpoints", "remotes", "servers"),
    "account_scopes": ("scopes", "oauth_scopes", "oauthScopes", "account_scopes", "permissions"),
    "side_effects": ("sideEffects", "side_effects", "writes", "write", "reads", "read"),
}
CAPABILITY_MANIFEST_KEYS = frozenset(key for keys in _CATEGORY_KEYS.values() for key in keys) | {"capabilities"}


def _safe_scalar(value: object, *, key: str, category: str) -> str | None:
    if isinstance(value, bool):
        return "enabled" if value else None
    if isinstance(value, (int, float)):
        return str(value)
    if not isinstance(value, str):
        return None
    text = " ".join(value.split()).strip()
    if not text or len(text) > _MAX_VALUE_LENGTH or _SECRET_KEY.search(key):
        return None
    if category in {"commands", "subprocesses"}:
        return text.split(maxsplit=1)[0]
    if category == "network_destinations" or _URL_KEY.search(key):
        try:
            parsed = urlsplit(text if "://" in text else f"//{text}")
        except ValueError:
            return None
        netloc = parsed.netloc.rsplit("@", 1)[-1]
        if not netloc:
            return None
        if netloc.startswith("["):
            closing = netloc.find("]")
            if closing < 0:
                return None
            origin = netloc[: closing + 1].lower()
            port = netloc[closing + 1 :]
            if port.startswith(":") and port[1:].isdigit():
                origin += port
        else:
            host, separator, port = netloc.rpartition(":")
            origin = (host if separator and port.isdigit() else netloc).lower()
            if separator and port.isdigit():
                origin += f":{port}"
        return f"{parsed.scheme.lower() + '://' if parsed.scheme else ''}{origin}"
    if category == "file_paths" or _PATH_KEY.search(key):
        text = re.sub(r"^/(?:Users|home)/[^/]+", "/<user>", text)
        text = re.sub(r"^[A-Za-z]:[\\/][^\\/]+", "<user>", text)
    return text


def _add_value(values: set[str], category: str, value: object, *, key: str) -> None:
    if isinstance(value, Mapping):
        if category == "network_destinations":
            name = value.get("name")
            if isinstance(name, str) and _SECRET_KEY.search(name):
                return
            for nested_key, nested_value in value.items():
                if not isinstance(nested_key, str) or not _URL_KEY.search(nested_key):
                    continue
                _add_value(values, category, nested_value, key=nested_key)
            return
        for nested_key, nested_value in value.items():
            if not isinstance(nested_key, str) or not nested_key or _SECRET_KEY.search(nested_key):
                continue
            if nested_key in {"name", "id", "key"}:
                _add_value(values, category, nested_value, key=category)
            elif category != "network_destinations":
                _add_value(values, category, nested_key, key=nested_key)
            if category != "environment_keys" and isinstance(nested_value, (Mapping, list, tuple, set)):
                _add_value(values, category, nested_value, key=nested_key)
        return
    if isinstance(value, (list, tuple, set)):
        for item in value:
            _add_value(values, category, item, key=key)
        return
    safe = _safe_scalar(value, key=key, category=category)
    if safe is not None:
        values.add(f"{category}:{safe}")


def _extract_manifest(manifest: Mapping[str, object], values: set[str], *, depth: int = 0) -> None:
    for category, keys in _CATEGORY_KEYS.items():
        for key in keys:
            if key in manifest:
                _add_value(values, category, manifest[key], key=key)
    capabilities = manifest.get("capabilities")
    if isinstance(capabilities, Mapping):
        for name, value in capabilities.items():
            if isinstance(name, str) and name and not _SECRET_KEY.search(name):
                safe_name = _safe_scalar(name, key="capability", category="capability")
                if safe_name is None:
                    continue
                values.add(f"capability:{safe_name}")
                if isinstance(value, (Mapping, list, tuple, set)):
                    _add_value(values, name, value, key=name)
    if depth >= 2:
        return
    for nested_key in ("mcpServers", "servers", "packages", "remotes"):
        nested = manifest.get(nested_key)
        if isinstance(nested, Mapping):
            for name, declaration in nested.items():
                if isinstance(name, str) and name and not _SECRET_KEY.search(name):
                    safe_name = _safe_scalar(name, key="integration", category="integration")
                    if safe_name is not None:
                        values.add(f"integration:{safe_name}")
                if isinstance(declaration, Mapping):
                    _extract_manifest(declaration, values, depth=depth + 1)
        elif isinstance(nested, list):
            for declaration in nested:
                if isinstance(declaration, Mapping):
                    _extract_manifest(declaration, values, depth=depth + 1)
    for key, value in manifest.items():
        if isinstance(key, str) and key.lower().endswith("tools") and key not in _CATEGORY_KEYS["tools"]:
            _add_value(values, "tools", value, key=key)


def extract_declared_capabilities(packages: Iterable[NormalizedPackage]) -> tuple[str, ...]:
    """Return deterministic, redacted capability claims for normalized packages."""
    values: set[str] = set()
    for package in packages:
        for component, names in package.components.items():
            for name in names:
                safe = _safe_scalar(name, key=component, category=component)
                if safe is not None:
                    values.add(f"component:{component}:{safe}")
        _extract_manifest(package.raw_manifest, values)
        if len(values) >= _MAX_CAPABILITIES:
            break
    return limit_capabilities(values)


def limit_capabilities(values: Iterable[str]) -> tuple[str, ...]:
    """Apply the public snapshot size bound after aggregating packages."""
    return tuple(sorted({item for item in values if isinstance(item, str) and item})[:_MAX_CAPABILITIES])


def capability_digest(declared: Iterable[str]) -> str | None:
    """Hash normalized declarations without retaining raw manifest content."""
    values = sorted({item for item in declared if isinstance(item, str) and item})
    if not values:
        return None
    payload = "\n".join(values).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
