"""Exercise the native hook launch scan wire in integration tests."""

from __future__ import annotations

import json
from pathlib import Path

from codex_plugin_scanner.guard import runtime_artifact_reconciliation as reconciliation
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_answer


def launches_stale(
    harness: str,
    install: dict[str, object],
    guard_home: Path,
    extra_paths: tuple[Path, ...] = (),
    digest: str | None = None,
) -> bool:
    answer = runtime_answer(
        "native-hook-launch-scan-v2",
        "hook-launch-scan",
        {
            "schema": "hook-launch-scan.v2",
            "runtime_digest": digest,
            "interpreter": reconciliation._scan_interpreter(guard_home.resolve()),
            "installs": [
                {
                    "harness": harness,
                    "manifest_json": json.dumps(install["manifest"]) if "manifest" in install else None,
                    "extra_paths": [str(path) for path in extra_paths],
                    "hooks_ready": True,
                }
            ],
        },
        output_limit=64 * 1024,
        timeout_seconds=10.0,
    )
    assert answer is not None
    stale = answer["installs"][harness]["needs_repair"]
    assert isinstance(stale, bool)
    return stale
