"""Optional standalone owner for the exact freshly initialized Guard schema."""

from __future__ import annotations

import errno
import os
from os import link as _link
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from .mdm.runtime_request import runtime_answer
from .native_runtime import native_bundled_helper_status

# SHA-256 of the exact concatenated generated recovery manifest, not a
# database or schema version supplied by the request.
_SCHEMA_SHA256 = "18b6ac331be5f0c4931274ae51764bc6b5c6a64e84bbeb7c6bcab7087428c168"


def _missing_entry(path: Path) -> bool:
    """Only a successful lstat absence proves a missing SQLite entry."""
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    except OSError as error:
        raise RuntimeError("Guard could not verify its fresh store destination.") from error
    return False


def _fresh_destination(home: Path) -> bool:
    if not _missing_entry(home / "guard.db"):
        return False
    for name in ("guard.db-wal", "guard.db-shm", "guard.db-journal"):
        if not _missing_entry(home / name):
            # This is not ordinary capability absence. The previous Python
            # initializer must not open a new database beside old sidecars.
            raise RuntimeError("Guard cannot initialize a fresh store beside an orphaned SQLite sidecar.")
    return True


def _hardlink_supported(directory: Path) -> bool:
    # Probe only within the private staging filesystem, never the live store.
    # The native owner still performs the authoritative no-replace link.
    with TemporaryDirectory(prefix="link-probe-", dir=directory) as probe:
        source = Path(probe) / "source"
        source.touch(mode=0o600, exist_ok=False)
        try:
            _link(source, Path(probe) / "target")
        except OSError as error:
            if error.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
                return False
            raise RuntimeError("Guard could not verify its fresh store publication support.") from error
    return True


def initialize_fresh_schema(home: Path, *, deadline: float) -> bool:
    """False only before native dispatch; an uncertain owner is never retried."""
    home = home.resolve(strict=True)
    if not _fresh_destination(home) or os.name != "posix":
        return False
    bundled = native_bundled_helper_status(deadline_monotonic=deadline)
    if not bundled.available or not bundled.compatible or bundled.identity is None:
        _fresh_destination(home)
        return False
    dispatched = False
    unsupported_link = False
    request_id = uuid4().hex

    def mark_dispatch() -> None:
        nonlocal dispatched
        dispatched = True

    with TemporaryDirectory(prefix="sqlite-recovery-", dir=home) as directory:

        def build_request() -> dict[str, object] | None:
            nonlocal unsupported_link
            # runtime_answer calls this only after verifying that the selected
            # runtime matches the bundled digest and offers the exact feature.
            if not _hardlink_supported(Path(directory)):
                unsupported_link = True
                return None
            return {
                "schema": "guard-sqlite-store-fresh-init-request.v1",
                "schema_sha256": _SCHEMA_SHA256,
                "request_id": request_id,
                "home": str(home),
                "stage": str(Path(directory) / "guard.db"),
            }

        response = runtime_answer(
            "native-sqlite-store-fresh-init-v1",
            "sqlite-store-fresh-init",
            build_request,
            output_limit=4096,
            deadline=deadline,
            bounded_input=True,
            required_runtime_sha256=bundled.identity.sha256,
            on_dispatch=mark_dispatch,
        )
        if not dispatched:
            fresh = _fresh_destination(home)
            if unsupported_link and not fresh:
                raise RuntimeError("Guard fresh store destination changed before initialization.")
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
