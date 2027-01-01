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
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

from ..runtime.contained_authority import AUTHORITY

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
CONTAINED_SINK_AUTHORITY_SECONDS = AUTHORITY["sink_timeout_ms"] / 1000


def _lane_wait_seconds(guard_home: Path) -> float:
    """How long to wait for a running daemon to reopen the direct lane."""
    plan = AUTHORITY["lane_wait"].get(os.name)
    if plan is None or not (guard_home / plan["marker"]).is_file():
        return 0.0
    return float(plan["wait_ms"]) / 1000


def forward_contained_command(
    args: argparse.Namespace, context: HarnessContext, workspace: Path | None, store: GuardStore
) -> int | None:
    """Let a capable selected runtime claim and finish the call exactly once."""
    import signal
    import socket
    import subprocess
    import threading
    from contextlib import suppress

    from ..desktop_core_currency import superseded_desktop_core
    from ..hook_review.hook_worker import HookWorker
    from ..native_runtime import _verified_selection, native_runtime_status
    from ..native_runtime_request_scope import _status_binary_unchanged

    if workspace is None or sys.platform not in {"darwin", "linux"}:
        return None
    status = native_runtime_status(deadline_monotonic=time.monotonic() + 10)
    selected = _verified_selection(status, "contained-cli-sink-v1")
    if selected is None or superseded_desktop_core() is not None:
        return None
    if threading.current_thread() is not threading.main_thread() or not _status_binary_unchanged(status):
        return 126
    command = [
        str(selected[0].path),
        "contained-workspace-sink",
        "--cli-timeout-seconds",
        str(args.timeout_seconds),
        "--harness",
        str(args.harness),
        "--guard-home",
        str(context.guard_home),
        "--workspace",
        str(workspace),
        "--request-file",
        str(args.request_file),
        "--request-sha256",
        str(args.request_sha256),
        "--home",
        str(context.home_dir),
    ]
    worker: HookWorker | None = None
    child: subprocess.Popen[bytes] | None = None
    handlers = {}

    def forward(signum: int, _frame: object) -> None:
        if child is not None:
            with suppress(OSError):
                child.send_signal(signum)

    try:
        host, peer = socket.socketpair()
        with host, peer:
            host.settimeout(35)
            with subprocess.Popen(command, stdin=peer.fileno()) as child:
                try:
                    peer.close()
                    for sig in (signal.SIGINT, signal.SIGTERM):
                        handlers[sig] = signal.signal(sig, forward)
                    request = host.recv(1)
                    if request == b"P":
                        worker = HookWorker(store=store, workspace=workspace, home_dir=context.home_dir)
                    if request in (b"P", b"L") and superseded_desktop_core() is None:
                        host.sendall(b"+")
                except BaseException:
                    # Popen waits on context exit, even if the handshake timed out.
                    with suppress(OSError):
                        child.kill()
                    raise
                finally:
                    host.close()
                code = child.wait()
                return code if code >= 0 else 128 - code
    except (OSError, ValueError, RuntimeError):
        return 126
    finally:
        for signum, handler in handlers.items():
            signal.signal(signum, handler)
        if worker is not None:
            worker.close()


def _run_guard_execute_contained_test_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    **_kwargs: object,
) -> int:
    if guard_home is None or workspace is None or context is None or store is None:
        return 126

    # Only parsed CLI launches own the process signals and standard streams.
    # Embedded callers supply their own authority and execution context.
    if getattr(args, "guard_command", None) == "execute-contained-test":
        result = forward_contained_command(args, context, workspace, store)
        if result is not None:
            return result

    from ..desktop_core_currency import OUT_OF_SYNC_REASON, superseded_desktop_core
    from ..native_payload_facts import HOOK_EXECUTION_ENVIRONMENT_KEY, current_hook_execution_environment
    from ..native_resident_client import native_resident_client_failure_code, native_resident_client_first_failure
    from ..runtime.contained_authority import CONTAINED_DIRECT_ANSWER_SECONDS
    from ..runtime.contained_test_hook import read_contained_test_request, run_authorized_contained_test
    from ..runtime.restricted_pytest import RestrictedPytestError
    from ..runtime.restricted_workspace_grant_lookup import grant_store
    from .commands_hook_native_authority import try_native_hook_authority
    from .contained_failure_note import record_contained_failure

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
                    AUTHORITY["receipt_only"]: True,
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
                direct_answer_seconds=CONTAINED_DIRECT_ANSWER_SECONDS,
            )
        # Codes and a time only: what a failure record carries to say why the
        # resident did not answer.
        diagnosis["authority_elapsed_ms"] = int((time.monotonic() - started) * 1000)
        cause = first_failure[0] if first_failure else native_resident_client_failure_code()
        if cause:
            diagnosis["cause"] = cause
        return answer

    payload: dict[str, object] | None = None
    try:
        payload = read_contained_test_request(
            Path(args.request_file),
            str(args.request_sha256),
            workspace=workspace,
            consume=True,
        )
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


__all__ = [
    "CONTAINED_SINK_AUTHORITY_SECONDS",
    "_run_guard_execute_contained_test_command",
    "_run_guard_pytest_contained_command",
]
