"""Shared diagnostics and previous-runtime refusal proof for installed MCP tests."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from contextlib import nullcontext
from pathlib import Path

from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker


def _publication_diagnostic(worker: HookWorker, expected_build: str) -> dict[str, object]:
    """Failure-only, bounded publication state; never log policy or integrity material."""
    from codex_plugin_scanner.guard.native_policy_publisher_transitions import loaded_transitions

    publisher = worker.policy_snapshot_publisher
    status = publisher._last_runtime_status
    capabilities = getattr(status, "capabilities", None)
    return {
        "publisher_error": publisher.last_error,
        "publisher_runtime_matches": getattr(capabilities, "build_sha", None) == expected_build,
        "transition_plan_loaded": loaded_transitions() is not None,
        "snapshot_available": publisher.current_snapshot_binding() is not None,
        "ack_target_bound": publisher._direct_lane_ack_target is not None,
        "ack_file_present": publisher._direct_lane_ack_path().is_file(),
        "evidence_bound": publisher._direct_lane_evidence_bound,
        "relay_view_bound": publisher._direct_lane_mcp_relay is not None,
        "resident_startup_required": publisher._resident_startup_required,
    }


def _assert_incompatible_previous_relay_refused(root: Path) -> None:
    """The installed CLI refuses before starting a synthetic server with a mismatched catalog."""
    from ci.gauntlet.windows_job import CREATE_SUSPENDED, KillOnCloseJob

    home, guard, workspace = root / "home", root / "guard", root / "workspace"
    for path in (home, guard, workspace):
        path.mkdir(parents=True)
    preserved = guard / "preexisting-fixture-state"
    preserved.write_bytes(b"prior state must remain untouched\n")
    sentinel = root / "server-started"
    server = root / "server.py"
    server.write_text(f"from pathlib import Path\nPath({str(sentinel)!r}).touch()\n", encoding="utf-8")
    env = {
        **os.environ,
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "APPDATA": str(home / "AppData" / "Roaming"),
        "LOCALAPPDATA": str(home / "AppData" / "Local"),
    }
    command = [
        sys.executable,
        "-I",
        "-m",
        "codex_plugin_scanner.cli",
        "guard",
        "codex-mcp-proxy",
        f"--guard-home={guard}",
        f"--home={home}",
        f"--workspace={workspace}",
        "--server-name=synthetic",
        "--source-scope=global",
        f"--config-path={home / '.codex' / 'config.toml'}",
        "--transport=stdio",
        f"--command={sys.executable}",
        f"--arg={server}",
    ]
    # The old runtime is genuinely selected. If this regression launches it,
    # retire the entire Windows child tree by the existing kill-on-close job.
    job_context = KillOnCloseJob() if os.name == "nt" else nullcontext()
    with (
        job_context as job,
        tempfile.TemporaryFile(mode="w+b") as stdout,
        tempfile.TemporaryFile(mode="w+b") as stderr,
        subprocess.Popen(
            command,
            cwd=workspace,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            creationflags=CREATE_SUSPENDED if job is not None else 0,
        ) as session,
    ):
        try:
            if job is not None:
                job.assign_and_resume(session)  # pyright: ignore[reportArgumentType]
            exit_code = session.wait(timeout=35)
        finally:
            if session.poll() is None:
                if job is not None:
                    job.terminate()
                session.kill()
        stdout.seek(0)
        stderr.seek(0)
        assert exit_code == 1
        assert not stdout.read() and not sentinel.exists()
        message = stderr.read().decode("utf-8", errors="replace")
        assert "does not match the installed command-policy catalog" in message
        assert "HOL_GUARD_NATIVE_BINARY" in message and "hol-guard repair" in message
    # An incompatible packaged program must not be published or rewrite
    # authority or state in the synthetic Guard home to make an old runtime fit.
    assert not (guard / "native-runtime").exists()
    assert not (guard / "guard.db").exists()
    assert list(guard.iterdir()) == [preserved]
    assert preserved.read_bytes() == b"prior state must remain untouched\n"
