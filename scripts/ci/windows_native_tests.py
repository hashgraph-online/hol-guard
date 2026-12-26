"""Build, keep and run the Windows native test selections.

The required Windows jobs run a fixed list of Rust tests. Compiling the two
large test crates takes most of their time, so a run whose Rust inputs match a
main build reuses that build's test executables. The tests themselves always
run: `run` starts every selection below and fails when one runs no test.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci.compiler_state import remove_state
from scripts.ci.fast_native_runtime import RELEASE, build_environment, build_from_state

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "manifest.json"
RAN = re.compile(r"^test result: ok\. (\d+) passed;", re.MULTILINE)


class Target(NamedTuple):
    """One test executable, and the arguments of each time it runs."""

    name: str
    build: tuple[str, ...]
    runs: tuple[tuple[str, ...], ...]


SUITES: dict[str, tuple[Target, ...]] = {
    "runtime": (
        Target(
            "hol-guard-runtime",
            ("-p", "hol-guard-runtime", "--lib"),
            (
                # Hook-workspace ownership boundaries.
                ("directory_trust::hook_workspace_windows_tests", "--nocapture"),
                # Encrypted secret initialization and reads.
                (
                    "--exact",
                    "encrypted_secret_store::tests::parallel_secret_initialization_uses_the_same_key",
                    "encrypted_secret_store::tests::legacy_keystream_fallback",
                    "encrypted_secret_store::entries::windows_tests::"
                    "windows_authenticated_vault_read_does_not_create_or_repair_state",
                ),
                (
                    "--exact",
                    "agent_network_local::journal::tests::inherited_journal_is_protected_without_replacing_ciphertext",
                    "agent_network_local::journal::tests::journal_repair_refuses_multiple_links",
                ),
                # Workspace publication readiness.
                ("windows_workspace_readiness", "--nocapture"),
                (
                    "--exact",
                    "policy_snapshot_publish::tests::changed_posture_retires_the_sidecar_generation_before_push",
                ),
                # Hook posture sidecar upgrade.
                (
                    "--exact",
                    "hook_watch_posture::tests::commits_postures_only_for_the_persisted_ack",
                    "hook_watch_posture::tests::reads_the_signed_postures_from_an_inherited_windows_sidecar",
                    "hook_watch_posture::tests::vault::binds_the_acked_snapshot_to_the_current_vault_key",
                    "hook_watch_posture::tests::resident_confirmation::"
                    "refuses_to_persist_postures_after_resident_replacement",
                ),
                # Hook removal progress recovery.
                (
                    "--exact",
                    "hook_removal_sweep::progress::receipt::tests::"
                    "occupied_backup_root_skips_and_acknowledged_finish_retires_only_receipt_data",
                ),
                # Browser protocol relay.
                (
                    "browser_relay",
                    "mcp_relay_started_browser",
                    "mcp_relay_browser",
                    "secret_store_platform",
                    "browser_secret",
                ),
                # Workspace box: one copy for the whole list, one copy-back, undo.
                ("windows_box", "--nocapture"),
                # A per-user Python started from a private copy.
                ("windows_readonly::python", "--nocapture"),
                # A hook program that is missing, damaged or stopped still stops the call.
                ("claude_hook_fail_closed", "--nocapture"),
            ),
        ),
    ),
    "command": (
        Target(
            "guard-command-integration",
            ("-p", "guard-command", "--test", "integration"),
            (
                # Compound command routing.
                ("pretool_windows_compound_shapes", "--nocapture"),
                # Heredoc workspace spelling.
                ("pretool_python_heredoc_workspace_path", "--nocapture"),
                # Browser launch rows and the shipped command source fixtures.
                ("browser_launch_gate_rows", "portable_command_source_fixtures"),
                # Review kept where the container cannot start.
                ("pretool_windows_container_probe", "--nocapture"),
                # A complete per-user Python is contained; a look-alike keeps its review.
                ("pretool_windows_user_python_base", "--nocapture"),
                # An unproven list enters the box whole, or keeps its review.
                ("pretool_windows_contained_entry", "--nocapture"),
                # Absolute paths the box layer cannot move.
                ("box_layer_paths", "--nocapture"),
            ),
        ),
        # Restricted test launch budget and pipe merge, private desktop probe, and
        # first use of a new private directory by several callers at once.
        Target(
            "guard-runtime-windows-process",
            ("-p", "guard-runtime-windows-process", "--lib"),
            (
                ("restricted_output_launch", "--nocapture"),
                ("private_desktop", "--nocapture"),
                ("created_directory",),
            ),
        ),
        # Box layer: undo record, copy-back and restore; a run's time limit.
        Target("guard-undo-journal", ("-p", "guard-undo-journal", "--lib"), (("write_ahead", "--nocapture"),)),
        Target(
            "guard-contained-process",
            ("-p", "guard-contained-process", "--lib"),
            (("box_layer", "withheld_left", "time_limit", "--nocapture"),),
        ),
        Target("guard-browser-relay", ("-p", "guard-browser-relay", "--lib"), ((),)),
    ),
}


def cargo_command(target: Target, configs: list[str]) -> list[str]:
    """Return the locked release build of one test executable."""
    overrides = [part for config in configs for part in ("--config", config)]
    return [
        "cargo",
        "test",
        *overrides,
        "--manifest-path",
        "rust/Cargo.toml",
        "--locked",
        "--release",
        *target.build,
        "--no-run",
        "--message-format=json-render-diagnostics",
    ]


def built_executable(messages: str) -> tuple[Path, Path]:
    """Return the single test executable cargo reported, and its package directory."""
    found = []
    for line in messages.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if (
            message.get("reason") == "compiler-artifact"
            and message.get("executable")
            and message.get("profile", {}).get("test")
        ):
            found.append((Path(message["executable"]), Path(message["manifest_path"]).parent))
    if len(found) != 1:
        raise ValueError(f"expected one test executable, cargo reported {len(found)}")
    return found[0]


def compile_target(command: list[str], incremental: bool) -> str:
    """Compile one test executable and return cargo's messages."""
    if incremental:
        with tempfile.TemporaryFile("w+", encoding="utf-8") as messages:
            outcome = build_from_state(command, ROOT, build_environment(os.environ), messages)
            if outcome.code == 0:
                messages.seek(0)
                return messages.read()
        if outcome.rejected:
            raise subprocess.CalledProcessError(outcome.code, command)
        print("::warning::The incremental build failed; building again without saved state.", flush=True)
        remove_state(ROOT / RELEASE)
    return subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, encoding="utf-8", check=True).stdout


def build(suite: str, directory: Path, configs: list[str], incremental: bool = False) -> None:
    """Compile a suite and copy its executables with a manifest of where each runs."""
    directory.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for target in SUITES[suite]:
        command = cargo_command(target, configs)
        executable, package = built_executable(compile_target(command, incremental))
        kept = f"{target.name}{executable.suffix}"
        shutil.copy2(executable, directory / kept)
        manifest[target.name] = {
            "executable": kept,
            "package": package.resolve().relative_to(ROOT).as_posix(),
        }
    # Written last, so a partial build never looks complete.
    (directory / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run(suite: str, directory: Path) -> int:
    """Run every selection of a suite; return the number that failed."""
    manifest = json.loads((directory / MANIFEST).read_text(encoding="utf-8"))
    # Cargo creates this directory for integration tests before it starts them.
    (ROOT / "rust/target/tmp").mkdir(parents=True, exist_ok=True)
    failures = 0
    for target in SUITES[suite]:
        entry = manifest[target.name]
        package = ROOT / entry["package"]
        environment = {**os.environ, "CARGO_MANIFEST_DIR": str(package)}
        for arguments in target.runs:
            print(f"::group::{target.name} {' '.join(arguments)}", flush=True)
            completed = subprocess.run(
                [str((directory / entry["executable"]).resolve()), *arguments],
                cwd=package,
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            print(completed.stdout, end="", flush=True)
            print("::endgroup::", flush=True)
            passed = [int(count) for count in RAN.findall(completed.stdout)]
            if completed.returncode != 0:
                failures += 1
                print(f"::error::{target.name} exited {completed.returncode}: {' '.join(arguments)}", flush=True)
            elif not passed or passed[-1] == 0:
                # A renamed test would otherwise pass by matching nothing.
                failures += 1
                print(f"::error::{target.name} ran no test: {' '.join(arguments)}", flush=True)
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "run"))
    parser.add_argument("--suite", choices=tuple(SUITES), required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--config", action="append", default=[], help="Extra cargo config file for the build")
    parser.add_argument("--incremental", action="store_true", help="Build from, and leave behind, compiler state")
    arguments = parser.parse_args(argv)
    if arguments.action == "build":
        build(arguments.suite, arguments.directory, arguments.config, arguments.incremental)
        return 0
    return 1 if run(arguments.suite, arguments.directory) else 0


if __name__ == "__main__":
    sys.exit(main())
