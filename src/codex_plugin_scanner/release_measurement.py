"""Measure Git snapshots without loading the runtime probe or write collector."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass

from .guard.mdm.runtime_request import runtime_answer

_SCHEMA = "guard.scanner-release-binding.v1"


@dataclass(frozen=True, slots=True, repr=False)
class PackageMeasurement:
    """Measure the actual immutable bytes at each boundary, independently of any asserted digest."""

    revision: str | None
    package_bytes: bytes
    captured_at: int
    expires_at: int

    def binding(self) -> dict[str, object]:
        return {
            "revision": self.revision,
            "measuredSha256": hashlib.sha256(self.package_bytes).hexdigest() if self.package_bytes else None,
            "capturedAt": self.captured_at,
            "expiresAt": self.expires_at,
        }


@dataclass(frozen=True, slots=True, repr=False)
class ReleaseSource:
    """Raw Git commit and complete file frames, without checkout transformations."""

    commit: str
    files: tuple[tuple[str, str], ...]


def _measure(
    source: ReleaseSource, revision: str, max_age_hours: int = 24, *, static_export: bool = False
) -> PackageMeasurement | None:
    # Reject ambiguous frames before joining. Native validation reconstructs
    # the Git tree, checks paths and verifies the full pinned commit ID.
    started = int(time.time())
    if type(source) is not ReleaseSource or type(source.files) is not tuple:
        return None
    if type(source.commit) is not str or len(source.commit) > 65536 or not 0 < len(source.files) <= 2048:
        return None
    schema = _SCHEMA
    size = 0
    for item in source.files:
        if type(item) is not tuple or len(item) != 2:
            return None
        path, content = item
        if type(path) is not str or type(content) is not str:
            return None
        if path.startswith(":"):
            if not static_export:
                return None
            schema = "guard.scanner-release-binding.v2"
        size += len(path) + len(content) + 2
        if size > 4 * 1024 * 1024 or "\0" in path or "\0" in content:
            return None
    snapshot = "".join(f"{path}\0{body}\0" for path, body in sorted(source.files))
    measurement = PackageMeasurement(revision, snapshot.encode("utf-8"), started, started + max_age_hours * 3600)
    request = json.dumps(
        {"schema": schema, "revision": revision, "commit": source.commit, "snapshot": snapshot},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    if len(request.encode("utf-8")) > 4 * 1024 * 1024:
        return None
    answer = runtime_answer(
        "native-scanner-release-binding-v1",
        "scanner-release-binding",
        request,
        output_limit=512,
        timeout_seconds=5,
        bounded_input=True,
    )
    expected = {"schema": schema, "revision": revision, "sha256": measurement.binding()["measuredSha256"]}
    return measurement if answer == expected else None
