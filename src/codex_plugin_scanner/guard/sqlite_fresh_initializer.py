"""Optional standalone owner for the exact freshly initialized Guard schema."""

from __future__ import annotations

import errno
import os
import re
import sys
from os import link as _link
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from .mdm.runtime_request import runtime_answer
from .native_runtime import _bundled_runtime_candidate, native_bundled_helper_status, native_mode, native_runtime_status
from .native_runtime_absence import (
    native_bundled_runtime_absent,
    native_runtime_all_candidates_absent,
    native_runtime_hostless,
)

# SHA-256 of the exact concatenated generated recovery manifest, not a
# database or schema version supplied by the request.
_FEATURE = "native-sqlite-store-fresh-init-v1"
_SCHEMA_SHA256 = "5f8a194175fd39d203fadeb477373c8f42ca35f239ec7f51663d06dff6013515"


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


def _linux_fat_mount(directory: Path) -> bool:
    """Only a positively identified FAT filesystem explains EPERM as no hard links."""
    if sys.platform != "linux":
        return False
    try:
        path = directory.resolve(strict=True)
        before = path.stat()
        device = f"{os.major(before.st_dev)}:{os.minor(before.st_dev)}"
        candidates: list[tuple[int, str]] = []
        # The kernel octal-escapes mount point whitespace and backslashes.
        # Match the mount's device and closest containing mount point.
        for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
            left, right = line.split(" - ", 1)
            fields = left.split()
            if fields[2] != device:
                continue
            mount = Path(re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), fields[4]))
            if path == mount or mount in path.parents:
                candidates.append((len(mount.parts), right.split()[0]))
        after = path.stat()
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino) or not candidates:
            return False
        deepest = max(depth for depth, _ in candidates)
        matching = [kind for depth, kind in candidates if depth == deepest]
        return len(matching) == 1 and matching[0] in {"vfat", "msdos", "exfat"}
    except (IndexError, OSError, RuntimeError, UnicodeError, ValueError):
        return False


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
            if error.errno == errno.EPERM and _linux_fat_mount(Path(probe)):
                return False
            raise RuntimeError("Guard could not verify its fresh store publication support.") from error
    return True


def _fresh_runtime_absent() -> bool:
    # An empty local store carries no native authority. Source validation
    # may explicitly select a missing executable; initialize only the schema
    # in that case and let subsequent native configuration/decision calls
    # fail closed normally. Other hostless scanner routes remain auto-only.
    if native_runtime_hostless():
        return True
    return native_mode() == "force" and native_runtime_all_candidates_absent()


def initialize_fresh_schema(home: Path, *, deadline: float) -> bool:
    """False only before native dispatch; an uncertain owner is never retried."""
    home = home.resolve(strict=True)
    if not _fresh_destination(home) or os.name != "posix":
        return False
    hostless = _fresh_runtime_absent()
    selected = native_runtime_status(deadline_monotonic=deadline)
    if not selected.available or not selected.compatible or selected.identity is None or selected.capabilities is None:
        if (
            not selected.available
            and selected.identity is None
            and hostless
            and _fresh_runtime_absent()
            and _fresh_destination(home)
        ):
            return False
        raise RuntimeError("Guard could not verify its selected fresh store runtime.")
    if _FEATURE not in selected.capabilities.features:
        if not _fresh_destination(home):
            raise RuntimeError("Guard fresh store destination changed before initialization.")
        return False  # verified installed prior runtime
    # Source builds and staged evaluator wheels explicitly force a validated
    # developer binary. The fresh owner is wheel-only, so retain the historical
    # initializer there, but never treat an invalid installed bundle as absent.
    developer = (
        selected.mode == "force"
        and selected.manifest is None
        and selected.identity.path != _bundled_runtime_candidate()
        and native_bundled_runtime_absent()
    )
    bundled = native_bundled_helper_status(deadline_monotonic=deadline)
    if not bundled.available or not bundled.compatible or bundled.identity is None:
        if developer and native_bundled_runtime_absent() and _fresh_destination(home):
            return False
        raise RuntimeError("Guard could not verify its bundled fresh store runtime.")
    if selected.identity.sha256 != bundled.identity.sha256:
        if not _fresh_destination(home):
            raise RuntimeError("Guard fresh store destination changed before initialization.")
        return False  # verified mixed-runtime compatibility, before dispatch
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
            _FEATURE,
            "sqlite-store-fresh-init",
            build_request,
            output_limit=4096,
            deadline=deadline,
            bounded_input=True,
            required_runtime_sha256=bundled.identity.sha256,
            reject_duplicate_reply_keys=True,
            on_dispatch=mark_dispatch,
        )
        if not dispatched:
            fresh = _fresh_destination(home)
            if unsupported_link and fresh:
                return False
            if not fresh:
                raise RuntimeError("Guard fresh store destination changed before initialization.")
            raise RuntimeError("Guard could not dispatch its verified fresh store runtime.")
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
