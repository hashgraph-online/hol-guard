"""One-line upgrade offer after a human scan pass with high-severity findings.

Every decision — whether the day already spent its nudge, whether the pass is
a value moment at all, what the sentence says — lives in the native runtime's
``upgrade-nudge-state`` command. This renderer only forwards the severity
counts and prints what it is handed, so a scan is never disturbed by its own
promotion: any failure or refusal reads as silence, and machine formats never
carry the line at all.
"""

from __future__ import annotations

import contextlib
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from .cli_ui import emit_hint
from .models import ScanResult, Severity

NO_UPGRADE_NUDGES_ENV = "HOL_GUARD_NO_UPGRADE_NUDGES"


def upgrade_nudges_disabled(environ: dict[str, str] | None = None) -> bool:
    """Truthiness for the opt-out, matching the rest of the CLI's env flags."""

    env = os.environ if environ is None else environ
    value = env.get(NO_UPGRADE_NUDGES_ENV, "")
    return value.strip().lower() not in {"", "0", "false", "no", "off"}


def stderr_is_not_terminal() -> bool:
    """Whether stderr is a pipe, a file or nothing at all rather than a reading human."""

    try:
        stream = sys.stderr
        if stream is None:
            return True
        return not stream.isatty()
    except Exception:
        # The optional hint never interrupts the scan it follows, however odd
        # the interpreter's stream state.
        return True


def emit_scan_upgrade_nudge(
    result: ScanResult,
    *,
    guard_home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> None:
    """Print the day's one upgrade hint when the runtime offers it.

    Silent on every failure path: a scan answer is worth more than the line
    beneath it, and a missing runtime must never turn a security report into
    an error.
    """
    if upgrade_nudges_disabled(environ):
        return
    if stderr_is_not_terminal():
        # CI logs and piped output are not a reading human; the offer belongs
        # in a terminal, and an ephemeral runner has no use for it anyway.
        return
    counts = result.severity_counts or {}
    critical = int(counts.get(Severity.CRITICAL.value, 0) or 0)
    high = int(counts.get(Severity.HIGH.value, 0) or 0)
    if critical + high == 0:
        # No candidate moment, so there is nothing to ask the runtime: a clean
        # scan exits without the helper's latency or the home resolution cost.
        return
    try:
        from .guard.config import resolve_guard_home
        from .guard.native_upgrade_nudge_state import (
            UpgradeNudgeStateError,
            native_upgrade_nudge_state,
        )
    except Exception:
        # A missing or partially installed guard package is silence, never an
        # error in the scan report.
        return
    try:
        home = guard_home if guard_home is not None else resolve_guard_home()
        outcome = native_upgrade_nudge_state(
            home,
            "scan_result",
            now=datetime.now(timezone.utc).isoformat(),
            critical=critical,
            high=high,
        )
    except UpgradeNudgeStateError:
        return
    except Exception:
        # The hint must never outrank the report it follows.
        return
    if not isinstance(outcome, dict) or outcome.get("show") is not True:
        return
    nudge = outcome.get("nudge")
    if not isinstance(nudge, dict):
        return
    text = nudge.get("text")
    if isinstance(text, str) and text.strip():
        # A closed stderr consumer must not fail the scan it followed.
        with contextlib.suppress(Exception):
            emit_hint(text.strip())


__all__ = ["NO_UPGRADE_NUDGES_ENV", "emit_scan_upgrade_nudge", "stderr_is_not_terminal", "upgrade_nudges_disabled"]
