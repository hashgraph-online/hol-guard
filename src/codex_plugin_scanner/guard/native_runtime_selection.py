"""Selected-runtime checks and durable launch targets.

Dependencies are resolved through the public native_runtime bridge at call
time, so both installed callers and existing patch points stay on that bridge.
"""

from __future__ import annotations

from pathlib import Path

from .native_runtime_values import NativeRuntimeIdentity, NativeRuntimeManifest, NativeRuntimeStatus


def verified_bundle() -> tuple[NativeRuntimeIdentity, NativeRuntimeManifest] | None:
    """Validate the shipped binary without launching a capability probe."""
    from . import native_runtime as runtime

    identity = runtime._validate_binary(runtime._bundled_runtime_candidate())
    if identity is None:
        return None
    manifest, error = runtime._manifest_for_bundled_identity(identity)
    return (identity, manifest) if error is None and manifest is not None else None


def _scoped_manifest_still_valid(status: NativeRuntimeStatus) -> bool:
    """True while a bundled status's manifest still decodes identically.

    ``stat()`` metadata cannot see a manifest-only rewrite, so the bounded
    manifest JSON (<= 16 KiB) is re-read on a hit rather than trusted blindly.
    """

    manifest = status.manifest
    identity = status.identity
    if manifest is None:
        return True
    if identity is None:
        return False
    from . import native_runtime as runtime

    current, error = runtime._manifest_for_bundled_identity(identity)
    return error is None and current == manifest


def _status_request_key(candidates: tuple[Path, ...]) -> tuple[str, tuple[str, ...]]:
    from . import native_runtime as runtime

    return runtime.native_mode(), tuple(str(candidate) for candidate in candidates)


def _verified_selection(
    status: NativeRuntimeStatus, *required: str
) -> tuple[NativeRuntimeIdentity, tuple[str, ...]] | None:
    if not status.available or not status.compatible or status.identity is None or status.capabilities is None:
        return None
    features = status.capabilities.features
    return (status.identity, features) if set(required).issubset(features) else None


def runtime_for_call(
    feature: str, *, deadline_monotonic: float | None
) -> tuple[NativeRuntimeIdentity, tuple[str, ...]] | None:
    """A verified executable borrowed for a synchronous call."""
    from . import native_runtime as runtime

    return runtime._verified_selection(runtime.native_runtime_status(deadline_monotonic=deadline_monotonic), feature)


def persistent_executable(
    feature: str, *, guard_home: Path, deadline_monotonic: float | None = None, no_stand_in: bool = False
) -> Path | None:
    """Resolve an executable that survives teardown of a one-file installation."""
    from . import native_runtime as runtime

    status = runtime.native_runtime_status(deadline_monotonic=deadline_monotonic)
    selection = runtime._verified_selection(status, feature)
    if selection is None:
        return None
    identity, features = selection
    pinned = no_stand_in and status.mode == "force"
    if pinned:
        from .native_runtime import Path, os

        forced = Path(os.environ.get(runtime._NATIVE_BINARY_ENV) or "").expanduser()
        if forced.is_absolute() and forced.is_file() and runtime._resolved_candidate_path(forced) != identity.path:
            return None
    if not getattr(runtime.sys, "frozen", False):
        return identity.path
    from .native_runtime import time

    deadline = deadline_monotonic if deadline_monotonic is not None else time.monotonic() + 30
    publish = "native-durable-runtime-publish-v1"
    if publish not in features:
        if pinned:
            return None
        helper = runtime._verified_selection(
            runtime.native_bundled_helper_status(deadline_monotonic=deadline), feature, publish
        )
        if helper is None:
            return None
        identity, _ = helper
    try:
        home = guard_home.absolute()
        from .native_runtime import json

        request = json.dumps(
            {
                "schema": "durable-runtime-publish.v1",
                "guard_home": str(home),
                "sha256": identity.sha256,
                "size": identity.size,
            }
        )
        from .native_runtime import time

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        output = runtime._run_native_process(
            identity.path,
            ("durable-runtime-publish", "--stdin"),
            input_text=request,
            timeout_seconds=remaining,
            output_limit=65536,
        )
        target = home / "native-runtime" / identity.sha256 / identity.path.name
        from .native_runtime import json

        if output and json.loads(output) == {"path": str(target)}:
            return target
    except (ValueError, OSError, RuntimeError):
        return None
    return None
