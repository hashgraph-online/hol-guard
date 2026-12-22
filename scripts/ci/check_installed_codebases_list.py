"""Verify the native Codebases listing from the isolated dashboard CI wheel."""

from __future__ import annotations

import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch
from zipfile import ZipFile

if TYPE_CHECKING:
    from codex_plugin_scanner.guard.codex_hook_launch_runtime import BoundedHookProcessResult
    from codex_plugin_scanner.guard.store import GuardStore


_FEATURE = "codebase-check-report-v1"
_OPERATION = "read_workspace_assessment_codebase_report"
_ROW_COUNT = 515


def run_observed_console(console: str, args: list[str]) -> None:
    """Record the actual store calls; never substitute a reply or allow fallback."""
    from codex_plugin_scanner.guard import codebase_report_legacy
    from codex_plugin_scanner.guard.store import GuardStore

    real_call = GuardStore._native_store_call
    pages: list[tuple[str, bool]] = []

    def call(
        owner: GuardStore,
        method: str,
        request: Mapping[str, object],
        *,
        busy_timeout_seconds: float | None = None,
    ) -> object:
        if isinstance(report_format := request.get("report_format"), str):
            assert method == _OPERATION
            pages.append((report_format, "after" in request))
        return real_call(owner, method, request, busy_timeout_seconds=busy_timeout_seconds)

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("the installed capable runtime must not enter legacy Codebases reporting")

    sys.argv = [console, *args]
    with (
        patch.object(GuardStore, "_native_store_call", call),
        patch.object(codebase_report_legacy, "build_older_report", no_legacy),
    ):
        try:
            runpy.run_path(console, run_name="__main__")
        except SystemExit as exit_:
            if exit_.code != 0:
                raise
    expected_format = "json" if "--json" in args else "text"
    assert pages == [(expected_format, False), (expected_format, True)]


def seed_report(store: GuardStore) -> tuple[list[tuple[str, str, str, int, int]], list[str]]:
    rows = [("a" * 64, f"{i:064x}", f"/example/codebase-{i:04d}", i, i % 2) for i in range(_ROW_COUNT)]
    with store._connect() as connection:
        connection.executemany(
            """
            INSERT INTO workspace_assessment_state
            (codebase_key, worktree_key, private_root, admitted_at_ms, paused)
            VALUES (?, ?, ?, ?, ?)
            """,
            rows[::-1],
        )
        # Actual run rows exercise native state selection, not just empty history.
        # The greater run_id in a time tie wins, regardless of insertion order.
        runs = [
            (0, "sample-z-tie", "failed", 40),
            (0, "sample-a-tie", "completed", 40),
            (0, "sample-older", "queued", 30),
            (2, "sample-running", "running", 35),
            (4, "sample-partial", "partial", 35),
            (6, "sample-completed", "completed", 35),
            (8, "sample-stale", "completed", 35),
            (10, "sample-queued", "queued", 35),
            (513, "sample-paused", "running", 35),
            (514, "sample-final-page", "failed", 35),
        ]
        connection.executemany(
            """
            INSERT INTO workspace_assessment_runs
            (run_id, codebase_key, worktree_key, snapshot_digest, detector_set_digest,
             kind, trigger_kind, state, dirty_generation, created_at_ms, triggered_at_ms,
             finished_at_ms, lease_owner, lease_until_ms)
            VALUES (?, ?, ?, ?, ?, 'deterministic', 'manual', ?, 0, ?, ?, ?, ?, ?)
            """,
            [
                (
                    run_id,
                    rows[index][0],
                    rows[index][1],
                    "b" * 64,
                    "c" * 64,
                    state,
                    created,
                    created,
                    created if state in {"completed", "partial", "failed"} else None,
                    "fixture" if state == "running" else None,
                    2**62 if state == "running" else None,
                )
                for index, run_id, state, created in runs
            ],
        )
        connection.execute(
            "UPDATE workspace_assessment_state SET dirty_generation = 1 WHERE worktree_key = ?",
            (rows[8][1],),
        )
    states = ["paused" if row[4] else "waiting to check" for row in rows]
    for index, state in {
        0: "last check failed",
        2: "checking",
        4: "partly checked",
        6: "up to date",
        8: "changed since last check",
        10: "checking",
        514: "last check failed",
    }.items():
        states[index] = state
    return rows, states


def _stop_diagnostics(result: BoundedHookProcessResult) -> str:
    from codex_plugin_scanner.guard.native_approval_errors import FINITE_FAILURE_CODES

    # Report only fixed native codes and transport facts, never raw process
    # output, command arguments, identities, or fixture paths.
    code = result.stderr.strip()
    if code not in FINITE_FAILURE_CODES and code != "native_resident_supervisor_exit_pending":
        code = "unclassified" if code else "none"
    return (
        f"exit={result.returncode} timeout={result.timed_out} "
        f"containment_failed={result.containment_failed} capture_incomplete={result.capture_incomplete} "
        f"output_limit={result.output_limit_exceeded} code={code}"
    )


def _capture_stop_receipt(
    launch: Callable[..., BoundedHookProcessResult],
    prefix: tuple[str, ...],
    observations: list[str],
) -> Callable[..., BoundedHookProcessResult]:
    def observe(command: Sequence[str], **kwargs: Any) -> BoundedHookProcessResult:
        result = launch(command, **kwargs)
        if tuple(command[: len(prefix)]) == prefix:
            observations.append(_stop_diagnostics(result))
        return result

    return observe


def _generation_count(state_dir: Path) -> str:
    from codex_plugin_scanner.guard.native_resident_client import _state_files

    try:
        return str(len(_state_files(state_dir, strict=True)))
    except (OSError, RuntimeError):
        return "unknown"


@contextmanager
def _fixture(executable: Path) -> Iterator[tuple[Path, Path]]:
    """Retire authenticated fixture residents before deleting their home."""
    from codex_plugin_scanner.guard import native_resident_client
    from codex_plugin_scanner.guard.cli.update_retirement import retire_with_retry
    from codex_plugin_scanner.guard.config import resolve_guard_home
    from codex_plugin_scanner.guard.native_runtime import _isolated_environment

    root = Path(tempfile.mkdtemp(prefix="installed-codebases-")).resolve()
    home = root / "guard-home"
    with patch.dict(os.environ, {"HOME": str(root), "USERPROFILE": str(root)}):
        try:
            yield root, home
        finally:
            if Path.home().resolve() != root:
                raise RuntimeError("Codebases cleanup requires its temporary HOME")
            homes = {home: "codebases"}
            homes.setdefault(resolve_guard_home().resolve(), "default")
            environment = _isolated_environment()
            for target, label in sorted(homes.items()):
                state = target / "native-runtime"
                if not target.is_relative_to(root) or target == root or target.is_symlink() or state.is_symlink():
                    raise RuntimeError("Codebases cleanup found invalid fixture state")
                if not native_resident_client.close_native_resident_clients(target):
                    raise RuntimeError(f"Codebases fixture clients did not stop ({label})")
                if not state.is_dir():
                    continue
                before = _generation_count(state)
                observations: list[str] = []
                observe = _capture_stop_receipt(
                    native_resident_client.run_isolated_hook_process,
                    (str(executable), "resident-stop", "--state-dir", str(state)),
                    observations,
                )

                with patch.object(native_resident_client, "run_isolated_hook_process", observe):

                    def retire(timeout_seconds: float, *, guard_home: Path = target) -> bool:
                        return native_resident_client.retire_native_resident_for_update(
                            executable=executable,
                            guard_home=guard_home,
                            environment=environment,
                            timeout_seconds=timeout_seconds,
                        )

                    stopped = retire_with_retry(retire, sleep=time.sleep)
                if not stopped:
                    after = _generation_count(state)
                    detail = "; ".join(observations) or "no matching stop result"
                    raise RuntimeError(
                        f"Codebases fixture resident did not retire ({label}; {before}->{after} generations; {detail})"
                    )
            # Do not race a live resident or mask a failed stop with rmtree.
            shutil.rmtree(root)


def main(wheel: Path) -> None:
    assert sys.flags.isolated and sys.prefix != sys.base_prefix
    assert not os.environ.get("HOL_GUARD_NATIVE_BINARY")
    from codex_plugin_scanner.guard import native_codebase_report
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status
    from codex_plugin_scanner.guard.store import GuardStore

    prefix = Path(sys.prefix).resolve()
    module = Path(native_codebase_report.__file__).resolve()
    assert module.is_relative_to(prefix)
    bundled = module.parents[1] / "_native"
    with ZipFile(wheel) as archive:
        expected = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    assert json.loads((bundled / "runtime-manifest.json").read_bytes()) == expected
    status = native_runtime_status()
    assert status.available and status.compatible
    assert status.identity is not None and status.capabilities is not None and status.manifest is not None
    assert status.identity.path.resolve() == (bundled / "hol-guard-runtime").resolve()
    assert status.identity.sha256 == expected["runtime_sha256"]
    assert status.capabilities.build_sha == expected["source_sha"]
    assert _FEATURE in status.capabilities.features

    console = Path(sys.executable).parent / "hol-guard"
    assert console.is_file() and console.resolve().is_relative_to(prefix)
    with _fixture(status.identity.path) as (root, home):
        store = GuardStore(home)
        rows, states = seed_report(store)
        environment = {**os.environ, "HOME": str(root)}
        environment.pop("PYTHONPATH", None)
        args = ["codebases", "list", "--guard-home", str(home)]
        observed = [str(Path(__file__).resolve()), "--observe", str(console)]

        def run(entry: list[str], flags: list[str]) -> str:
            return subprocess.check_output(
                [sys.executable, "-I", *entry, *args, *flags],
                cwd=root,
                env=environment,
                text=True,
                timeout=45,
            )

        text = run([str(console)], [])
        raw_json = run([str(console)], ["--json"])
        assert text == run(observed, [])
        assert raw_json == run(observed, ["--json"])
        report = json.loads(raw_json)
        assert set(report) == {"codebases"}
        assert [(item["root"], item["check_state"]) for item in report["codebases"]] == [
            (row[2], state) for row, state in zip(rows, states, strict=True)
        ]
        assert text.splitlines() == [
            "Codebases Guard checks on this machine:",
            *(f"  {row[2]}  ({state})" for row, state in zip(rows, states, strict=True)),
        ]
    print("Installed Codebases report passed: 515 worktrees, text and JSON, two native pages each.")


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--observe":
        run_observed_console(sys.argv[2], sys.argv[3:])
    else:
        main(Path(sys.argv[1]))
