"""Independent containment steps and private cleanup diagnostics."""

from __future__ import annotations

import traceback
from pathlib import Path
from typing import Any

from ci.native_runtime import probe_installed_pi_output as probe


def cleanup_case_resources(
    daemon: Any, identity: Any, guard_home: Path, private: Path, failed: list[dict[str, str]] | None = None
) -> dict[str, Any]:
    """Drain daemon workers before retiring native residents; attempt both steps.

    ``failed`` is given each step that failed, the type of its error and the daemon's own fixed
    names for what kept running. None of these names anything private.
    """
    failures: list[Exception] = []
    diagnostics: list[str] = []
    for label, cleanup in (
        ("installed-daemon", lambda: probe._cleanup_installed_daemon(daemon)),
        ("native-resident", lambda: probe._cleanup_native(identity, guard_home)),
    ):
        try:
            cleanup()
        except Exception as exc:
            failures.append(exc)
            if failed is not None:
                row = {"step": label, "error": type(exc).__name__}
                running = getattr(daemon, "unfinished_stop_steps", ()) if label == "installed-daemon" else ()
                if running:
                    row["still_running"] = ",".join(sorted(set(running)))
                failed.append(row)
            diagnostics.append(f"{label}\n{traceback.format_exc()}")
    if failures:
        # Exception messages and paths stay out of public evidence exports.
        result = {"cleanup_ok": False, "cleanup_error": type(failures[0]).__name__}
        try:
            (private / "cleanup-error.txt").write_text("\n".join(diagnostics), encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            result["cleanup_diagnostic_error"] = type(exc).__name__
        return result
    return {"cleanup_ok": True}
