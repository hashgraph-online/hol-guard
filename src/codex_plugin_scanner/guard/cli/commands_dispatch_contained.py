"""Guard CLI dispatch for the contained run sinks.

The hook admits a contained run and hands it to these commands, which run it
only once the OS containment profile is active and Guard's authority still
backs the exact call.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

if TYPE_CHECKING:
    from ..harness_context import HarnessContext
    from ..store import GuardStore


def _run_guard_pytest_contained_command(
    args: argparse.Namespace,
    *,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    """Run pytest only after the versioned OS containment profile is active."""

    del input_text, output_stream
    from ..runtime.restricted_pytest import RestrictedPytestError, run_restricted_pytest

    command = list(getattr(args, "pytest_command", []) or [])
    try:
        return run_restricted_pytest(
            command,
            workspace=Path(str(args.workspace)) if getattr(args, "workspace", None) else Path.cwd(),
            cwd=Path(str(args.cwd)) if getattr(args, "cwd", None) else Path.cwd(),
            timeout_seconds=int(args.timeout_seconds),
            read_only_workspace=bool(getattr(args, "read_only_workspace", False)),
        )
    except RestrictedPytestError as error:
        print(f"{error.reason_code}: {error}", file=sys.stderr)
        return error.exit_code


# Each authority ask the contained sink makes gets this long. The sink runs
# after the hook already answered, so it is off the hook's clock; without a
# deadline of its own the resident gave every ask its one-second hook default,
# and on a slow host the Git proofs a Windows host step needs ran out of it.
# The answer then fell back to review and the run refused a call the hook had
# admitted. The bound stays under the native runtime's nine-second ceiling.
CONTAINED_SINK_AUTHORITY_SECONDS = 8.0

# How long the direct lane gets for one of those answers: what the resident
# gives a hook that names no budget. The lane's usual 0.75 s left the Git
# proofs under 0.4 s, too short on Windows, where each question to Git starts
# two processes. `git status` and `git diff` then went to a worker that often
# outlasted the whole ask, and a command the hook had allowed did not run.
_DIRECT_ANSWER_SECONDS = 2.5

# On Windows only one process at a time holds the acknowledgement the resident
# answers under. A sink that found it missing used to publish one of its own at
# once, which withdrew the daemon's and sent every other sandboxed command and
# its result check down the same path. The daemon restores its own within a few
# seconds, so the sink asks again for that long first.
_WINDOWS_LANE_WAIT_SECONDS = 6.0


def _lane_wait_seconds(guard_home: Path) -> float:
    """How long to wait for a running daemon to reopen the direct lane."""
    daemon_started = os.name == "nt" and (guard_home / "daemon-state.json").is_file()
    return _WINDOWS_LANE_WAIT_SECONDS if daemon_started else 0.0


def _run_guard_execute_contained_test_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    **_kwargs: object,
) -> int:
    from ..desktop_core_currency import OUT_OF_SYNC_REASON, superseded_desktop_core
    from ..hook_execution_environment import HOOK_EXECUTION_ENVIRONMENT_KEY
    from ..native_payload_facts import current_hook_execution_environment
    from ..native_resident_client import native_resident_client_failure_code, native_resident_client_first_failure
    from ..runtime.contained_test_hook import read_contained_test_request, run_authorized_contained_test
    from ..runtime.restricted_pytest import RestrictedPytestError
    from ..runtime.restricted_workspace_grant_lookup import grant_store
    from .commands_hook_native_authority import try_native_hook_authority
    from .contained_failure_note import record_contained_failure

    if guard_home is None or workspace is None or context is None or store is None:
        return 126

    def execution_workspace(original: dict[str, object]) -> Path:
        if "cwd" not in original:
            return workspace
        try:
            return Path(str(original["cwd"])).resolve(strict=True)
        except (OSError, RuntimeError) as error:
            raise RestrictedPytestError(
                "guard_contained_test_rejected",
                f"Execution directory is unavailable: {error}",
            ) from error

    seen: dict[str, object] = {}
    diagnosis: dict[str, object] = {}

    def authorize(original: dict[str, object]) -> dict[str, object]:
        cwd = execution_workspace(original)
        started = time.monotonic()
        deadline = started + CONTAINED_SINK_AUTHORITY_SECONDS
        diagnosis.clear()
        # Rendering an unavailable runtime's refusal makes requests of its
        # own, which replace the context's failure code; keep the first.
        with native_resident_client_first_failure() as first_failure:
            seen["receipt"] = answer = try_native_hook_authority(
                # Reuse the launch process's context for this exact sink attempt.
                payload={
                    **original,
                    "guard_containment_receipt_only": True,
                    HOOK_EXECUTION_ENVIRONMENT_KEY: current_hook_execution_environment(deadline=deadline),
                },
                harness=str(getattr(args, "harness", "omp")),
                home_dir=context.home_dir,
                guard_home=guard_home,
                workspace=cwd,
                store=store,
                deadline=deadline,
                trace=diagnosis,
                lane_wait_seconds=_lane_wait_seconds(guard_home),
                direct_answer_seconds=_DIRECT_ANSWER_SECONDS,
            )
        # Codes and a time only: what a failure record carries to say why the
        # resident did not answer.
        diagnosis["authority_elapsed_ms"] = int((time.monotonic() - started) * 1000)
        cause = first_failure[0] if first_failure else native_resident_client_failure_code()
        if cause:
            diagnosis["cause"] = cause
        return answer

    request_validated = False
    payload: dict[str, object] | None = None
    try:
        payload = read_contained_test_request(
            Path(args.request_file),
            str(args.request_sha256),
            workspace=workspace,
        )
        request_validated = True
        # A CLI that Desktop has replaced cannot reach the resident that
        # follows the new Core. Say so now instead of after every
        # acknowledgement window has run out.
        superseded = superseded_desktop_core()
        if superseded is not None:
            raise RestrictedPytestError(OUT_OF_SYNC_REASON, superseded.message())
        # The workspace sandbox asks this store for the grant it is widened by.
        with grant_store(store, harness=str(getattr(args, "harness", "omp"))):
            return run_authorized_contained_test(
                payload,
                workspace=workspace,
                timeout_seconds=int(args.timeout_seconds),
                home_dir=context.home_dir,
                authorize=authorize,
            )
    except RestrictedPytestError as error:
        print(f"{error.reason_code}: {error}", file=sys.stderr)
        record_contained_failure(
            store,
            harness=str(getattr(args, "harness", "omp")),
            receipt=seen.get("receipt"),
            reason_code=error.reason_code,
            exit_code=error.exit_code,
            payload=payload,
            diagnosis=diagnosis,
        )
        return error.exit_code
    finally:
        # A validated request is single-use. The sink removes it for every
        # harness because an OMP or Pi call that moves to the background settles
        # before its job reads the request, so the extension cannot.
        if request_validated:
            with suppress(OSError):
                request_file = Path(args.request_file)
                request_file.unlink(missing_ok=True)
                request_file.parent.rmdir()


__all__ = [
    "CONTAINED_SINK_AUTHORITY_SECONDS",
    "_run_guard_execute_contained_test_command",
    "_run_guard_pytest_contained_command",
]
