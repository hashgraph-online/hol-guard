"""Scenario clients for native context-digest operations retired from shipped Python.

These helpers keep existing independent token/identity vectors exercising the
real Rust owner through the shared bound transport. No authority is implemented
here; the production consumer token and launch-argv validation remain in place.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, cast

from codex_plugin_scanner.guard import native_context
from codex_plugin_scanner.guard.runtime import approval_context
from codex_plugin_scanner.guard.runtime.approval_context import NativeContextDigestUnavailableError


def _require_json_component(name: str, value: object) -> None:
    try:
        json.dumps(value, ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise TypeError(f"approval context component {name!r} must be JSON-compatible") from exc


def build_approval_context_token(
    *,
    identity: object,
    content: object,
    capabilities: object,
    policy: object,
    sandbox: object,
) -> str:
    """Build a deterministic token from JSON-compatible context components.

    Mapping keys are canonicalized, so their insertion order does not affect
    the result.  Each component is hashed independently with a domain label;
    only those digests are serialized into the returned token.  In particular,
    ``content`` may be any artifact-hash text and is never parsed or embedded.
    """

    for name, value in (
        ("identity", identity),
        ("content", content),
        ("capabilities", capabilities),
        ("policy", policy),
        ("sandbox", sandbox),
    ):
        _require_json_component(name, value)
    components: dict[str, object] = {
        "identity": identity,
        "content": content,
        "capabilities": capabilities,
        "policy": policy,
        "sandbox": sandbox,
        "extension_control_digest": approval_context.current_extension_control_binding_digest(),
    }
    try:
        result = approval_context._context_digest_result(
            "build_approval_context_token",
            {"components": components},
        )
    except NativeContextDigestUnavailableError:
        # Degrade deterministically over the already-validated components: the
        # unbound prefix still fails every validation path, but stored
        # restrictive rows (saved blocks) keyed by this token stay reachable
        # across identical degraded invocations.
        return approval_context._unbound_context_digest("approval-context-token", material=components)
    return cast(str, result["token"])


def resolved_runtime_launch_executable(identity: Mapping[str, object]) -> str | None:
    """Return the verified canonical executable path pinned by a launch identity.

    Resolved by the native ``runtime_launch_identity_projection`` kind; the
    result intentionally returns ``None`` for unverified identities.
    """

    _, executable, _ = native_context.context_runtime_launch_identity_projection(identity)
    return executable


def runtime_launch_identity_matches(
    expected_identity: Mapping[str, object],
    command: object,
    *,
    args: Sequence[object] = (),
    structured_command: bool = False,
    direct_executable: bool = False,
    search_path: str | None = None,
    cwd: Path | None = None,
    launch_env: Mapping[str, str] | None = None,
) -> bool:
    """Rebuild and compare all provable launch identity at a spawn boundary.

    Delegated to the native ``runtime_launch_identity_matches`` kind, which
    strips fresh ``reuse_nonce`` values (deliberately unprovable launch
    portions) and compares verification digests.  This remains a post-spawn
    containment check, not an atomic execution primitive — callers should
    launch the canonical executable returned by
    :func:`resolved_runtime_launch_executable`, validate immediately, and
    terminate the child before forwarding traffic on mismatch.
    """

    return context_runtime_launch_identity_matches(
        expected_identity,
        command,
        args=args,
        structured_command=structured_command,
        direct_executable=direct_executable,
        search_path=search_path,
        cwd=cwd,
        launch_env=launch_env,
    )


def _configured_values_payload(
    values: Mapping[str, str] | object,
    configured_keys: Sequence[str] | None,
) -> dict[str, object]:
    """Shape configured values for transport without re-deriving semantics.

    ``str(key)`` mirrors the legacy normalization of non-string mapping keys;
    the worker applies the authoritative strip/dedup/framing.  Non-mapping
    inputs pass through so the worker reproduces the legacy failure boundary.
    """

    # Mappings travel as caller-ordered ["key", value] pairs: distinct raw
    # keys can collide after the worker strips whitespace, and the legacy dict
    # comprehension resolved the collision by the last entry in caller order —
    # an ordering a plain JSON object cannot carry across transport.
    if not values:
        pairs: object = []
    elif isinstance(values, Mapping):
        pairs = [[str(key), value] for key, value in values.items()]
    else:
        # Same boundary the legacy `.items()` AttributeError produced.
        raise TypeError("configured values must be a mapping or None")
    return {
        "values": pairs,
        "configured_keys": ([str(key) for key in configured_keys] if configured_keys is not None else None),
    }


def build_configured_environment_hash(
    environment: Mapping[str, str] | None,
    *,
    configured_keys: Sequence[str] | None = None,
) -> str:
    """Hash configured environment values without exposing or binding ambient values."""

    try:
        result = approval_context._context_digest_result(
            "configured_environment_hash",
            _configured_values_payload(environment, configured_keys),
        )
    except NativeContextDigestUnavailableError:
        # Deterministic so artifact content hashes don't churn; callers must
        # reject this sentinel rather than treat it as an exact binding.
        return f"{native_context._UNBOUND_PREFIX}configured-environment"
    return cast(str, result["digest"])


def context_runtime_executable_identity(
    command: object,
    *,
    search_path: str | None = None,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    require_executable: bool = True,
    guard_home: Path | None = None,
) -> dict[str, Any]:
    """Resolve and content-bind an executable through native authority; no fallback."""
    result = native_context.native_context_digest(
        "runtime_executable_identity",
        {
            "command": command if command is None or isinstance(command, (str, int, float, bool, list, dict)) else None,
            # The in-process reference resolved a bare command with
            # `shutil.which(..., path=search_path or os.environ["PATH"])`; the
            # resident cannot see the ambient PATH, so fall back here.
            "search_path": search_path if search_path is not None else os.environ.get("PATH"),
            "cwd": str(cwd) if cwd is not None else None,
            "home_dir": str(home_dir) if home_dir is not None else None,
            "require_executable": require_executable,
        },
        guard_home=native_context._resolve_digest_home(guard_home),
    )
    identity = result.get("runtime_identity") if isinstance(result, dict) else None
    if not isinstance(result, dict) or result.get("status") != "ok" or not isinstance(identity, dict):
        raise native_context._unavailable("native_runtime_executable_identity_unavailable")
    return identity


def context_runtime_launch_identity_matches(
    expected_identity: Mapping[str, object],
    command: object,
    *,
    args: Sequence[object] = (),
    structured_command: bool = False,
    direct_executable: bool = False,
    search_path: str | None = None,
    cwd: Path | None = None,
    launch_env: Mapping[str, str] | None = None,
    guard_home: Path | None = None,
) -> bool:
    """`runtime_launch_identity_matches` — rebuild current identity natively and compare."""
    result = native_context.native_context_digest(
        "runtime_launch_identity_matches",
        {
            "expected_identity": dict(expected_identity),
            "command": command if command is None or isinstance(command, (str, int, float, bool, list, dict)) else None,
            "args": list(args),
            "structured_command": structured_command,
            "direct_executable": direct_executable,
            "search_path": search_path,
            "cwd": str(cwd) if cwd is not None else None,
            "launch_env": native_context._ambient_launch_environment(launch_env),
        },
        guard_home=native_context._resolve_digest_home(guard_home),
    )
    verdict = result.get("runtime_identity_match") if isinstance(result, dict) else None
    if not isinstance(result, dict) or result.get("status") != "ok" or not isinstance(verdict, bool):
        raise native_context._unavailable("native_runtime_launch_identity_matches_unavailable")
    return verdict
