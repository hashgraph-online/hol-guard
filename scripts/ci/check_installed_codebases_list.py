"""Verify the native Codebases listing from the isolated dashboard CI wheel."""

from __future__ import annotations

import json
import os
import runpy
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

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
    with tempfile.TemporaryDirectory(prefix="installed-codebases-") as scratch:
        root = Path(scratch)
        home = root / "guard-home"
        store = GuardStore(home)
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
        environment = {**os.environ, "HOME": scratch}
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
        states = ["paused" if row[4] else "waiting to check" for row in rows]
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
