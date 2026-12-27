"""Build, keep and run the Windows native test selections.

The required Windows jobs run a fixed list of Rust tests. Compiling the two
large test crates takes most of their time, so a run whose Rust inputs match a
main build reuses that build's test executables. The tests themselves always
run: `run` starts every selection in `windows_native_test_suites.py` and fails
when one runs no test or a required named native Git regression is missing.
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

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci.compiler_state import remove_state
from scripts.ci.fast_native_runtime import RELEASE, build_environment, build_from_state
from scripts.ci.windows_native_test_suites import GIT_REQUIRED_NAMES, SUITES, Target

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "manifest.json"
RAN = re.compile(r"^test result: ok\. (\d+) passed;", re.MULTILINE)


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
    parser.add_argument("--config", action="append", default=[], help="Extra cargo config file for the build")
    parser.add_argument("--incremental", action="store_true", help="Build from, and leave behind, compiler state")
    arguments = parser.parse_args(argv)
    if arguments.action == "build":
        build(arguments.suite, arguments.directory, arguments.config, arguments.incremental)
        return 0
    return 1 if run(arguments.suite, arguments.directory) else 0


if __name__ == "__main__":
    sys.exit(main())
