"""Safe normalization and comparison of AI integration capabilities.

The scanner records capability *claims* for comparison with behavior evidence.
Values are deliberately reduced to names, bounded paths, or URL origins so a
manifest secret cannot become part of a public scan result.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterable, Mapping
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .capability_snapshot import public_observation as public_observation
from .capability_snapshot import valid_snapshot
from .plugin_release_evidence import launcher_identity, registry_launch_identity, server_binding
from .task_coverage import TASK_LABEL

if TYPE_CHECKING:
    from .ecosystems.types import NormalizedPackage

_MAX_CAPABILITIES = 512
_MAX_TRAVERSAL_NODES = 4096
_MAX_VALUE_LENGTH = 180
_PORTABLE_HOOK_CAPABILITIES = frozenset({"portable_hook_execution", "portable_hook_input"})
_SECRET_KEY = re.compile(r"(?:api[_-]?key|authorization|credential|password|secret|token|private[_-]?key)", re.I)
_SECRET_VALUE = re.compile(
    r"(?:bearer\s+|\b(?:gh[pous]_|sk-)[a-z0-9_-]+|(?:secret|token|password|api[_-]?key)(?:\s+|\s*[=:]))",
    re.I,
)
_PATH_KEY = re.compile(r"(?:file|path|directory|folder|workspace|mount)", re.I)
_URL_KEY = re.compile(r"(?:endpoint|host|origin|url|uri|remote|server)", re.I)

_OPERATIONS = {"read": "read", "reads": "read", "write": "write", "writes": "write"}
_CATEGORY_KEYS: dict[str, tuple[str, ...]] = {
    "tools": ("tools", "tool", "tool_names", "toolNames", "allowed-tools"),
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
    "side_effects": ("sideEffects", "side_effects", *_OPERATIONS),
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
    if category == "environment_keys":
        name = text.split("=", 1)[0].strip()
        return name if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) and not _SECRET_KEY.search(name) else None
    command_category = category in {"commands", "hooks", "subprocesses"}
    url_shaped = bool(re.match(r"^[a-z][a-z0-9+.-]*://", text, re.IGNORECASE) or text.startswith("//"))
    if (category == "network_destinations" or _URL_KEY.search(key)) and not url_shaped and _SECRET_VALUE.search(text):
        return None
    if category == "network_destinations" or _URL_KEY.search(key) or url_shaped:
        try:
            parsed = urlsplit(text if "://" in text or text.startswith("//") else f"//{text}")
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
    if command_category:
        tokens = text.split()
        skip_next = False
        for token in tokens:
            if skip_next:
                skip_next = False
                continue
            if token.startswith("--"):
                skip_next = "=" not in token
                continue
            if token.lower() == "bearer":
                skip_next = True
                continue
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
                continue
            if "=" in token and _SECRET_KEY.search(token.split("=", 1)[0]):
                continue
            if _SECRET_VALUE.search(token):
                continue
            return _redact_path(token)
        return None
    if _SECRET_VALUE.search(text):
        return None
    return _redact_path(text) if category == "file_paths" or _PATH_KEY.search(key) else text


def _redact_path(text: str) -> str:
    text = re.sub(r"^/(?:Users|home)/[^/]+", "/<user>", text)
    return re.sub(
        r"^[A-Za-z]:[\\/](?:Users|Documents and Settings)[\\/][^\\/]+",
        "<user>",
        text,
        flags=re.IGNORECASE,
    )


def _add_value(
    values: set[str],
    category: str,
    value: object,
    *,
    key: str,
    _depth: int = 0,
    _state: dict[str, int],
) -> None:
    _state["nodes"] += 1
    if _depth >= 8 or _state["nodes"] > _MAX_TRAVERSAL_NODES:
        return
    if category == "side_effects" and key in _OPERATIONS:
        operation = _OPERATIONS[key]
        if value is True:
            values.add(f"side_effects:{operation}")
        elif isinstance(value, str) and value.strip() and value.strip().casefold() != "false":
            values.add(f"side_effects:{operation}")
            # Even a hash can confirm a guessed path. Both public projections exclude file_paths.
            if not _SECRET_VALUE.search(value) and not _SECRET_KEY.search(value):
                digest = hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()
                values.add(f"file_paths:{operation}:{digest}")
        elif isinstance(value, Mapping) and value.get("enabled") is not False:
            for name, enabled in value.items():
                if _state["nodes"] >= _MAX_TRAVERSAL_NODES:
                    break
                if not isinstance(name, str) or enabled is False or enabled is None:
                    _state["nodes"] += 1
                    continue
                target = name if enabled is True and name != "enabled" else enabled
                _add_value(values, category, target, key=key, _depth=_depth + 1, _state=_state)
        elif isinstance(value, (list, tuple, set)):
            for item in value:
                if _state["nodes"] >= _MAX_TRAVERSAL_NODES:
                    break
                _add_value(values, category, item, key=key, _depth=_depth + 1, _state=_state)
        return
    if category == "side_effects" and isinstance(value, str) and value in _OPERATIONS:
        values.add(f"side_effects:{_OPERATIONS[value]}")
        return
    if category.casefold() in {"prompt", "prompts", "prompt_name"}:
        # Strings can be entire prompts. Never traverse messages, arguments or templates.
        if isinstance(value, Mapping):
            name = value.get("name")
            if (
                isinstance(name, str)
                and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name)
                and not _SECRET_VALUE.search(name)
            ):
                values.add(f"prompt_name:{name}")
            return
        if not isinstance(value, (list, tuple, set)):
            return
    if isinstance(value, Mapping):
        if category == "network_destinations":
            name = value.get("name")
            if isinstance(name, str) and _SECRET_KEY.search(name):
                return
            for nested_key, nested_value in value.items():
                if not isinstance(nested_key, str) or not _URL_KEY.search(nested_key):
                    continue
                _add_value(values, category, nested_value, key=nested_key, _depth=_depth + 1, _state=_state)
            return
        for nested_key, nested_value in value.items():
            if not isinstance(nested_key, str) or not nested_key or _SECRET_KEY.search(nested_key):
                continue
            if category in {"side_effects", "account_scopes"} and nested_value is False:
                continue
            if category == "side_effects" and nested_key in _OPERATIONS:
                _add_value(values, category, nested_value, key=nested_key, _depth=_depth + 1, _state=_state)
                continue
            if category in {"commands", "hooks", "subprocesses"} and nested_key in {
                "args",
                "env",
                "environment",
                "headers",
                "options",
                "parameters",
                "value",
            }:
                continue
            if nested_key in {"name", "id", "key"}:
                _add_value(values, category, nested_value, key=category, _depth=_depth + 1, _state=_state)
            elif category != "network_destinations":
                _add_value(values, category, nested_key, key=nested_key, _depth=_depth + 1, _state=_state)
            if category != "environment_keys" and isinstance(nested_value, (Mapping, list, tuple, set)):
                _add_value(values, category, nested_value, key=nested_key, _depth=_depth + 1, _state=_state)
        return
    if isinstance(value, (list, tuple, set)):
        for item in value:
            if _state["nodes"] >= _MAX_TRAVERSAL_NODES:
                break
            _add_value(values, category, item, key=key, _depth=_depth + 1, _state=_state)
        return
    safe = _safe_scalar(value, key=key, category=category)
    if safe is not None:
        values.add(f"{category}:{safe}")


def _split_tool_list(text: str) -> list[str]:
    return [part for part in re.split(r"[,\s]+(?![^()]*\))", text) if part]


def _extract_manifest(
    manifest: Mapping[str, object],
    values: set[str],
    *,
    depth: int = 0,
    state: dict[str, int],
) -> None:
    if state["nodes"] >= _MAX_TRAVERSAL_NODES:
        return
    state["nodes"] += 1
    for category, keys in _CATEGORY_KEYS.items():
        if state["nodes"] >= _MAX_TRAVERSAL_NODES:
            return
        for key in keys:
            if state["nodes"] >= _MAX_TRAVERSAL_NODES:
                return
            if key in manifest:
                raw = manifest[key]
                if key == "allowed-tools" and isinstance(raw, str):
                    raw = _split_tool_list(raw)
                _add_value(values, category, raw, key=key, _state=state)
    capabilities = manifest.get("capabilities")
    if isinstance(capabilities, Mapping):
        for name, value in capabilities.items():
            if state["nodes"] >= _MAX_TRAVERSAL_NODES:
                return
            state["nodes"] += 1
            if isinstance(name, str) and name and not _SECRET_KEY.search(name):
                if name in _OPERATIONS or name in {"sideEffects", "side_effects"}:
                    _add_value(values, "side_effects", value, key=name, _depth=1, _state=state)
                    continue
                safe_name = _safe_scalar(name, key="capability", category="capability")
                if safe_name is None or safe_name in _PORTABLE_HOOK_CAPABILITIES:
                    continue
                values.add(f"capability:{safe_name}")
                if isinstance(value, (Mapping, list, tuple, set)):
                    _add_value(values, safe_name, value, key=safe_name, _depth=1, _state=state)
    if depth >= 2:
        return
    for nested_key in ("mcpServers", "servers", "packages", "remotes"):
        if state["nodes"] >= _MAX_TRAVERSAL_NODES:
            return
        nested = manifest.get(nested_key)
        if isinstance(nested, Mapping):
            for name, declaration in nested.items():
                if state["nodes"] >= _MAX_TRAVERSAL_NODES:
                    return
                state["nodes"] += 1
                if isinstance(name, str) and name and not _SECRET_KEY.search(name):
                    safe_name = _safe_scalar(name, key="integration", category="integration")
                    if safe_name is not None:
                        values.add(f"integration:{safe_name}")
                        if nested_key in {"mcpServers", "servers"} and isinstance(declaration, Mapping):
                            if identity := launcher_identity(safe_name, declaration):
                                values.add(f"launch_package:{identity}")
                            if binding := server_binding(safe_name, declaration):
                                values.add(f"launch_target:{binding}")
                if isinstance(declaration, Mapping):
                    if nested_key == "mcpServers" and isinstance(http_url := declaration.get("httpUrl"), str):
                        _add_value(values, "network_destinations", http_url, key="httpUrl", _state=state)
                    _extract_manifest(declaration, values, depth=depth + 1, state=state)
        elif isinstance(nested, list):
            for declaration in nested:
                if state["nodes"] >= _MAX_TRAVERSAL_NODES:
                    return
                state["nodes"] += 1
                if isinstance(declaration, Mapping):
                    if nested_key == "packages" and (coordinate := registry_launch_identity(declaration)):
                        values.add(f"launch_registry:{coordinate}")
                    _extract_manifest(declaration, values, depth=depth + 1, state=state)
    for key, value in manifest.items():
        if isinstance(key, str) and key.lower().endswith("tools") and key not in _CATEGORY_KEYS["tools"]:
            _add_value(values, "tools", value, key=key, _state=state)


def extract_declared_capabilities(packages: Iterable[NormalizedPackage]) -> tuple[str, ...]:
    """Return deterministic, redacted capability claims for normalized packages."""
    values: set[str] = set()
    state = {"nodes": 0}
    for package in packages:
        values.update(package.portable_hook_capabilities)
        for component, names in package.components.items():
            for name in names:
                safe = _safe_scalar(name, key=component, category=component)
                if safe is not None:
                    values.add(f"component:{component}:{safe}")
        for manifest in (package.raw_manifest, *package.component_manifests):
            _extract_manifest(manifest, values, state=state)
            if state["nodes"] >= _MAX_TRAVERSAL_NODES:
                break
        if state["nodes"] >= _MAX_TRAVERSAL_NODES:
            break
        if len(values) >= _MAX_CAPABILITIES:
            non_path_count = sum(not item.startswith("file_paths:") for item in values)
            if non_path_count >= _MAX_CAPABILITIES:
                break
    return limit_capabilities(values)


def limit_capabilities(values: Iterable[str]) -> tuple[str, ...]:
    """Apply the public snapshot size bound after aggregating packages."""
    unique = {item for item in values if isinstance(item, str) and item}
    if len(unique) > _MAX_CAPABILITIES:
        # Local target fingerprints must not crowd their public operations out of the snapshot.
        prioritized = sorted(unique, key=lambda item: (item.startswith("file_paths:"), item))
        return tuple(sorted(prioritized[:_MAX_CAPABILITIES]))
    return tuple(sorted(unique))


def capability_digest(declared: Iterable[str]) -> str | None:
    """Hash normalized declarations without retaining raw manifest content."""
    values = sorted({item for item in declared if isinstance(item, str) and item})
    if not values:
        return None
    payload = "\n".join(values).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def observed_capability_drift(
    snapshot: Mapping[str, object] | None,
    previous: Mapping[str, object] | None,
    *,
    current_task_absence: Callable[[], bool] | None = None,
) -> dict[str, object]:
    """Compare observations; a v1 snapshot alone cannot prove task absence."""
    if snapshot is None or not valid_snapshot(snapshot):
        return {"status": "unknown", "changedCapabilities": []}
    observed = snapshot.get("observed")
    if not isinstance(observed, list) or not observed:
        return {"status": "unknown", "changedCapabilities": []}
    observed_capabilities = sorted(observed)
    result: dict[str, object] = {
        "status": "observed",
        "changedCapabilities": [],
        "observedCapabilities": observed_capabilities,
        "observedCapabilityDigest": snapshot.get("digest"),
    }
    if previous is None:
        return result
    previous_observed = previous.get("observed")
    if not isinstance(previous_observed, list) or not previous_observed or not valid_snapshot(previous):
        return {"status": "unknown", "changedCapabilities": []}
    current_set = set(observed_capabilities)
    previous_set = set(previous_observed)
    added = sorted(current_set - previous_set)
    removed = sorted(previous_set - current_set)
    # A prior positive task observation is usable, but an absent label in a
    # historical v1 snapshot cannot establish that tasks were measured then.
    task_unknown = TASK_LABEL in added or (
        TASK_LABEL in removed
        and ("transport:stdio" not in previous_set or current_task_absence is None or not current_task_absence())
    )
    if task_unknown:
        added = [label for label in added if label != TASK_LABEL]
        removed = [label for label in removed if label != TASK_LABEL]
        result["status"] = "unknown"
    elif added or removed:
        result["status"] = "changed"
    else:
        result["status"] = "unchanged"
    result["changedCapabilities"] = [*(f"added:{item}" for item in added), *(f"removed:{item}" for item in removed)]
    result["baselineCapabilityDigest"] = previous["digest"]
    return result
