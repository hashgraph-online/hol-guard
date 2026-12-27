"""Authenticated local identity records for Guard-managed Codex hooks.

The Codex configuration is user-editable and therefore cannot establish Guard
ownership by itself.  Ownership rests on a private, Guard-owned key file that only the native
runtime creates, reads, signs with and removes; canonical manifests are
authenticated with HMAC-SHA256 under it. Python sees only the key's public
identity, and the key is never copied into Codex configuration or returned
by status APIs.
"""

from __future__ import annotations

import base64
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from .codex_hook_file_integrity import CodexHookIntegrityError, check_hook_validation_deadline

HOOK_MANIFEST_SCHEMA_VERSION = 2
HOOK_MANIFEST_MAC_ALGORITHM = "hmac-sha256"


_PATHS_FEATURE = "native-codex-hook-paths-v1"
_PATHS_COMMAND = "codex-hook-paths"
_PATHS_TIMEOUT_SECONDS = 10.0


@dataclass(frozen=True, slots=True)
class HookPaths:
    """The hook identity files one config target owns in a Guard home, as the runtime names them."""

    manifest: Path
    receipt: Path
    key: Path


def _paths_answer(guard_home: Path, config_path: Path | None) -> dict[str, object]:
    """The runtime's ``codex-hook-paths`` answer; a runtime that does not answer is
    a refused operation the caller repairs, never a guessed path."""

    from .mdm.runtime_request import runtime_answer

    request: dict[str, object] = {"guard_home": str(guard_home)}
    if config_path is not None:
        target = config_path.expanduser()
        request["config_path"] = str(target if target.is_absolute() else Path(os.getcwd()) / target)
    check_hook_validation_deadline()
    answer = runtime_answer(
        _PATHS_FEATURE,
        _PATHS_COMMAND,
        request,
        output_limit=64 * 1024,
        timeout_seconds=_PATHS_TIMEOUT_SECONDS,
    )
    check_hook_validation_deadline()
    if answer is None:
        raise hook_key_refusal("runtime_unavailable")
    return answer


def _named(answer: Mapping[str, object], key: str) -> Path:
    value = answer.get(key)
    if not isinstance(value, str) or not value:
        raise hook_key_refusal("runtime_unavailable")
    return Path(value)


def hook_paths(guard_home: Path, config_path: Path) -> HookPaths:
    """The manifest, receipt and key files ``config_path`` owns in ``guard_home``."""
    answer = _paths_answer(guard_home, config_path)
    return HookPaths(_named(answer, "manifest_path"), _named(answer, "receipt_path"), _named(answer, "key_path"))


def hook_manifest_file(guard_home: Path, config_path: Path) -> Path:
    """The manifest ``config_path`` owns in ``guard_home``, as the runtime names it."""
    return hook_paths(guard_home, config_path).manifest


def hook_secret_file(guard_home: Path) -> Path:
    """The Guard home's hook key file, as the runtime names it."""
    return _named(_paths_answer(guard_home, None), "key_path")


def _refusal(kind: str, reason: str) -> CodexHookIntegrityError:
    """Older observers return a bare reason instead of the native diagnostic."""
    from .native_hook_availability import offline_availability

    plan = offline_availability()["manifest_refusals"]
    code, message = plan[kind].get(reason, (reason, plan["fallback"]))
    return CodexHookIntegrityError(code, message)


def hook_key_refusal(reason: str) -> CodexHookIntegrityError:
    return _refusal("key", reason)


def manifest_refusal(reason: str) -> CodexHookIntegrityError:
    return _refusal("manifest", reason)


def atomic_write_bytes(path: Path, payload: bytes, *, mode: int, private: bool) -> None:
    """The resident owns publication and records the file identity in its journal."""
    from .native_transition_files import publication

    publication(
        "write",
        path.parent,
        path=os.path.abspath(path.expanduser()),
        payload=base64.b64encode(payload).decode("ascii"),
        mode=mode,
        private=private,
    )


__all__ = [
    "HOOK_MANIFEST_MAC_ALGORITHM",
    "HOOK_MANIFEST_SCHEMA_VERSION",
    "CodexHookIntegrityError",
    "hook_manifest_file",
    "hook_secret_file",
]
