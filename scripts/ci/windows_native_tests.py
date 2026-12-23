"""Build, keep and run the Windows native test selections.

The required Windows jobs run a fixed list of Rust tests. Compiling the two
large test crates takes most of their time, so a run whose Rust inputs match a
main build reuses that build's test executables. The tests themselves always
run: `run` starts every selection below and fails when one runs no test or a
required named native Git regression is missing.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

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
                ("browser_relay", "mcp_relay_started_browser", "mcp_relay_browser"),
                # Native Git projection with required prerequisites.
                ("windows_readonly::git::tests",),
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
            ),
        ),
        # Restricted test launch budget and pipe merge.
        Target(
            "guard-runtime-windows-process",
            ("-p", "guard-runtime-windows-process", "--lib"),
            (("restricted_output_launch", "--nocapture"),),
        ),
        Target("guard-browser-relay", ("-p", "guard-browser-relay", "--lib"), ((),)),
        # The command suite includes the core crate input partition.
        Target(
            "guard-contained-process",
            ("-p", "guard-contained-process", "--lib"),
            (("windows::readonly::git_tests",),),
        ),
    ),
}


# These selections must prove every named case, not merely run a nonempty set.
# The fixture-dependent skip sites read this per-selection environment.
GIT_REQUIRED_NAMES = {
    ("hol-guard-runtime", ("windows_readonly::git::tests",)): (
        "windows_readonly::git::tests::missing_prerequisite_fails_in_strict_mode",
        "windows_readonly::git::tests::only_repository_state_is_kept",
        "windows_readonly::git::tests::the_written_configuration_holds_only_read_settings",
        "windows_readonly::git::tests::only_code_that_names_git_copies_the_repository",
        "windows_readonly::git::tests::the_copied_history_names_files_but_holds_none_of_their_contents",
        "windows_readonly::git::tests::a_repository_with_no_commit_gets_no_history",
    ),
    ("guard-contained-process", ("windows::readonly::git_tests",)): (
        "windows::readonly::git_tests::missing_prerequisite_fails_in_strict_mode",
        "windows::readonly::git_tests::fixture_path_spelling_preserves_non_drive_prefixes",
        "windows::readonly::git_tests::python_fixture_starts_in_readonly_containment",
        "windows::readonly::git_tests::git_status_in_a_contained_run_reads_the_copied_repository",
        "windows::readonly::git_tests::git_without_the_copied_repository_reports_no_repository",
        "windows::readonly::git_tests::a_repository_over_the_budget_is_left_out",
        "windows::readonly::git_tests::git_status_in_a_linked_worktree_reads_that_worktree",
        "windows::readonly::git_tests::a_git_file_naming_a_worktree_that_does_not_name_it_back_is_not_followed",
    ),
}


def cargo_command(target: Target) -> list[str]:
    """Return the locked release build of one test executable."""
    return [
        "cargo",
        "test",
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


def build(suite: str, directory: Path) -> None:
    """Compile a suite and copy its executables with a manifest of where each runs."""
    directory.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for target in SUITES[suite]:
        command = cargo_command(target)
        completed = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, encoding="utf-8", check=True)
        executable, package = built_executable(completed.stdout)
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
            required_names = GIT_REQUIRED_NAMES.get((target.name, arguments), ())
            selection_env = (
                {**environment, "HOL_GUARD_REQUIRE_NATIVE_GIT_TESTS": "1"} if required_names else environment
            )
            completed = subprocess.run(
                [str((directory / entry["executable"]).resolve()), *arguments],
                cwd=package,
                env=selection_env,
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
            else:
                output_lines = set(completed.stdout.splitlines())
                missing = [name for name in required_names if f"test {name} ... ok" not in output_lines]
                if missing:
                    failures += 1
                    print(f"::error::{target.name} missing successful named tests: {', '.join(missing)}", flush=True)
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "run"))
    parser.add_argument("--suite", choices=tuple(SUITES), required=True)
    parser.add_argument("--directory", type=Path, required=True)
    arguments = parser.parse_args(argv)
    if arguments.action == "build":
        build(arguments.suite, arguments.directory)
        return 0
    return 1 if run(arguments.suite, arguments.directory) else 0


if __name__ == "__main__":
    sys.exit(main())
