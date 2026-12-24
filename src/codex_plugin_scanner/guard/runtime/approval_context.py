"""Opaque context binding for saved runtime approvals.

Approval evidence is valid only for the context that was reviewed.  These
tokens bind the five context dimensions that can invalidate a saved approval
without persisting their potentially sensitive source values.  The token is
not an authority or a signature; consumers must still resolve and claim saved
approval evidence through the policy store.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping, Sequence
from functools import lru_cache
from pathlib import Path
from typing import cast

from ..native_context import _UNBOUND_PREFIX
from .extension_control_runtime import current_extension_control_binding_digest

APPROVAL_CONTEXT_TOKEN_PREFIX = "guard-approval-context:v1:"


class NativeContextDigestUnavailableError(RuntimeError):
    """The native context-digest authority is required but unreachable."""


def _unbound_context_digest(label: str, *, material: object) -> str:
    """Return a degraded sentinel that can never validate as context proof.

    Builders degrade to this when the native digest authority is unreachable
    (``HOL_GUARD_NATIVE=off``, missing runtime, unprovisioned home).  The
    ``guard-context-unbound:`` prefix is rejected by token parsing, so
    equality between two degraded values can never mint approval reuse or an unchanged-context claim.
    Determinism over the caller's canonical ``material`` maps identical
    degraded inputs to one sentinel, so restrictive stored rows (saved
    blocks) keyed by artifact hash stay reachable, while validation still
    rejects every unbound value on sight.
    """

    canonical = json.dumps(
        {"label": label, "material": material},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return f"{_UNBOUND_PREFIX}{label}:{hashlib.sha256(canonical).hexdigest()}"


@lru_cache(maxsize=4)
def _context_digest_guard_home(home: str) -> Path:
    """Resolve the resident's guard home, cached per user home."""

    from ..config import resolve_guard_home_for_user_home

    return resolve_guard_home_for_user_home(Path(home))


def _context_digest_result(kind: str, fields: dict[str, object]) -> dict[str, object]:
    """Run one native ``context_digest`` sub-operation.

    The Rust worker owns the canonical encoding and hashing; this wrapper only
    transports the request and projects the typed result.  ``None`` (runtime
    unavailable, overloaded, or unbindable) raises the dedicated error, and a
    worker-side input rejection maps back to the legacy ``TypeError``
    boundary.

    Enforcement entry points bind their deployment's guard home so digest
    calls reach that flow's resident; unbound callers resolve the default
    home for this process.
    """

    from ..native_context import context_digest_guard_home, native_context_digest

    result = native_context_digest(
        kind,
        fields,
        guard_home=context_digest_guard_home() or _context_digest_guard_home(str(Path.home())),
    )
    if result is None:
        raise NativeContextDigestUnavailableError("native context digest authority unavailable")
    if result.get("status") != "ok":
        raise TypeError(f"approval context digest rejected input: {result.get('code')}")
    return result


def build_consumer_approval_context_token(request: Mapping[str, object]) -> str:
    """Build a consumer artifact's approval-context token natively.

    ``request`` carries the subject (a detected artifact or a removed one's
    stored snapshot), the launch and normalized cwd, the workspace, the
    detector telemetry, the policy component and the sandbox analysis. The
    runtime composes the components, builds the launch identity from the
    ambient environment and returns the token.
    """

    fields: dict[str, object] = {
        **request,
        "extension_control_digest": current_extension_control_binding_digest(),
    }
    try:
        result = _context_digest_result(
            "consumer_approval_context_token",
            {"request": {**fields, "launch_env": dict(os.environ)}},
        )
    except NativeContextDigestUnavailableError:
        # The launch environment carries credentials, so it stays out of the
        # degraded material; the unbound prefix fails every validation path.
        return _unbound_context_digest("approval-context-token", material=fields)
    return cast(str, result["token"])


def approval_context_token_is_well_formed(token: object, *, keep_prefixed_when_unavailable: bool = False) -> bool:
    """Whether a stored value is a well-formed v1 approval-context token.

    The token grammar has exactly one owner: the native authority that mints
    the token and compares two of them.  Callers here only need to tell a
    context token apart from a legacy artifact hash, so they ask that owner
    rather than decoding the token a second time — a second decoder could
    disagree about what counts as a token, and the narrower of the two
    opinions would decide whether a saved approval binds.

    An unreachable authority answers ``False`` by default.  Where the answer
    decides reuse, that is the restrictive direction: a value that cannot be
    shown to be a context token is treated as a legacy hash and never mints
    reuse on its own.  A policy key works the other way round, because a
    harness or global row drops a hash that is not a token and so binds to the
    whole artifact family, and the stored Claude permission key would fall
    back to an exact-command key that omits the policy and sandbox components.
    ``keep_prefixed_when_unavailable`` lets those callers keep any value
    carrying the token prefix while the authority is down, which keeps the
    narrower key.
    """

    # Only the prefix is read here, so a legacy hash costs no native round trip.
    if not isinstance(token, str) or not token.startswith(APPROVAL_CONTEXT_TOKEN_PREFIX):
        return False
    try:
        result = _context_digest_result(
            "approval_context_token_well_formed",
            {"token": token},
        )
    except (NativeContextDigestUnavailableError, TypeError):
        return keep_prefixed_when_unavailable
    return result.get("approval_context_token_well_formed") is True


def build_runtime_launch_identity(
    command: object,
    *,
    args: Sequence[object] = (),
    structured_command: bool = False,
    direct_executable: bool = False,
    search_path: str | None = None,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    launch_env: Mapping[str, str] | None = None,
    package_manager_binding: bool = False,
) -> dict[str, object]:
    """Content-bind an executable and any local code-bearing entrypoint.

    Launch-vector parsing, launcher tables, entrypoint resolution from the
    real launch cwd, and nonce semantics all live in the native
    ``runtime_launch_identity`` context-digest kind; this wrapper only
    transports the call. Ambiguous, unsupported, stdin-backed, or
    unreadable entrypoints receive a fresh nonce so saved approvals fail
    closed.
    """

    from ..native_context import context_runtime_launch_identity

    return context_runtime_launch_identity(
        command,
        args=args,
        structured_command=structured_command,
        direct_executable=direct_executable,
        search_path=search_path,
        cwd=cwd,
        home_dir=home_dir,
        launch_env=launch_env,
        package_manager_binding=package_manager_binding,
    )


def runtime_launch_identity_is_reusable(identity: Mapping[str, object]) -> bool:
    """Return whether every launch-identity dimension was proven stable."""

    from ..native_context import context_runtime_launch_identity_projection

    reusable, _, _ = context_runtime_launch_identity_projection(identity)
    return reusable


def resolved_runtime_launch_argv(
    identity: Mapping[str, object],
    *,
    args: Sequence[str] = (),
) -> tuple[str, ...] | None:
    """Return a path-pinned argv for a verified direct executable launch.

    Pinned by the native ``runtime_launch_identity_projection`` kind, which
    re-probes shebang bytes and resolves the interpreter chain without
    persisting raw shebang material in the identity.
    """

    from ..native_context import context_runtime_launch_identity_projection

    _, _, argv = context_runtime_launch_identity_projection(identity, args=args)
    return argv
