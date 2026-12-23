"""Optional standalone owner for the exact freshly initialized Guard schema."""

from __future__ import annotations

import os
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from .mdm.runtime_request import runtime_answer
from .native_runtime import native_bundled_helper_status

# SHA-256 of the exact concatenated generated recovery manifest, not a
# database or schema version supplied by the request.
_SCHEMA_SHA256 = "18b6ac331be5f0c4931274ae51764bc6b5c6a64e84bbeb7c6bcab7087428c168"


def initialize_fresh_schema(home: Path, *, deadline: float) -> bool:
    """False only before native dispatch; an uncertain owner is never retried."""
    if os.name != "posix":
        return False
    home = home.resolve(strict=True)
    if os.path.lexists(home / "guard.db"):
        return False
    bundled = native_bundled_helper_status(deadline_monotonic=deadline)
    if not bundled.available or not bundled.compatible or bundled.identity is None:
        return False
    dispatched = False
    request_id = uuid4().hex

    def mark_dispatch() -> None:
        nonlocal dispatched
        dispatched = True

    with TemporaryDirectory(prefix="sqlite-recovery-", dir=home) as directory:
        response = runtime_answer(
            "native-sqlite-store-fresh-init-v1",
            "sqlite-store-fresh-init",
            {
                "schema": "guard-sqlite-store-fresh-init-request.v1",
                "schema_sha256": _SCHEMA_SHA256,
                "request_id": request_id,
                "home": str(home),
                "stage": str(Path(directory) / "guard.db"),
            },
            output_limit=4096,
            deadline=deadline,
            bounded_input=True,
            required_runtime_sha256=bundled.identity.sha256,
            on_dispatch=mark_dispatch,
        )
        if not dispatched:
            return False
        if (
            response
            != {
                "schema": "guard-sqlite-store-fresh-init-result.v1",
                "schema_sha256": _SCHEMA_SHA256,
                "request_id": request_id,
                "status": "installed",
            }
            or not (home / "guard.db").is_file()
        ):
            # Do not enter SQLite recovery or initialize the same path through
            # a second owner after the native process could have published.
            raise RuntimeError("Guard could not confirm its native fresh store initialization.")
    return True
