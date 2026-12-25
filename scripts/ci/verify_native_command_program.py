"""Stage and strictly verify current native projections on every build event.

Cargo compiles the authored command/MCP sources into the native binary before
this step. Tracked descriptors and public catalogs retain their existing
locations and maintainer publication flow. A stale committed projection is not
an instruction to skip tests or rebuild Rust after generating test fixtures.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _run(command: list[str]) -> None:
    """Stop immediately on invalid sources, a stale compiler, or a bad output."""
    completed = subprocess.run(command, cwd=ROOT, check=False)
    if completed.returncode:
        raise SystemExit(completed.returncode)


def _wait_for(signal: Path, seconds: float = 1200.0) -> None:
    """Wait until the caller reports that the build has ended."""
    deadline = time.monotonic() + seconds
    while not signal.exists():
        if time.monotonic() > deadline:
            raise SystemExit("The build was never reported as finished")
        time.sleep(0.2)


def _stage_directory(destination: Path, summary: dict, unavailable: str) -> None:
    """Keep only files verified for this build, never stale compatibility copies."""
    source = ROOT / "docs/guard/extensions"
    files = ["README.md"]
    if summary["legacy"] == "available":
        files.extend(["catalog.v1.json", "catalog.v2.json"])
    else:
        files.append(unavailable)
    destination.mkdir()
    for name in files:
        (destination / name).write_bytes((source / name).read_bytes())
    (destination / "summary.json").write_text(json.dumps(summary, sort_keys=True) + "\n", encoding="utf-8")


def _prepare_directory(compiler: Path, built: Path | None = None, output: Path | None = None) -> Path:
    """Keep one private inventory alive across all five unchanged checks."""
    scripts = str(ROOT / "scripts")
    sys.path.insert(0, scripts)
    try:
        import build_native_command_program as program
        import prepare_extension_directory as directory
        from native_projection_inventory import ProjectionInventory

        with ProjectionInventory(ROOT, compiler) as inventory:
            arguments = ["--compiler", str(inventory.compiler)]
            for phase, extra in (
                ("public-descriptors", ["--check-public-descriptors"]),
                ("command-build", []),
                ("command-check", ["--check"]),
            ):
                if built is not None and phase == "command-build":
                    # The first phase only reads. A build rejects its own output
                    # when any file in the checkout changes while it runs, so
                    # nothing may be written here before it has ended.
                    _wait_for(built)
                started = time.monotonic()
                inventory.validate()
                result = program.main([*arguments, *extra], inventory=inventory)
                if result:
                    raise SystemExit(result)
                inventory.validate()
                print(f"Projection preparation {phase} completed in {time.monotonic() - started:.3f}s", flush=True)
            for check in (False, True):
                started = time.monotonic()
                inventory.validate()
                summary = directory.prepare(inventory.compiler, check=check, root=ROOT, inventory=inventory)
                print(json.dumps(summary, sort_keys=True), flush=True)
                inventory.validate()
                phase = "directory-check" if check else "directory-build"
                print(f"Projection preparation {phase} completed in {time.monotonic() - started:.3f}s", flush=True)
        if output is not None:
            _stage_directory(output, summary, directory.UNAVAILABLE)
        return inventory.compiler
    finally:
        sys.path.remove(scripts)


def main(argv: list[str] | None = None) -> int:
    """Stage current projections, then reject any source, compiler or embedded-program mismatch."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True)
    parser.add_argument(
        "--prepare-directory", action="store_true", help="Prepare and check directory outputs in this invocation."
    )
    parser.add_argument("--directory-output", type=Path, help="Stage checked directory files in a new directory.")
    parser.add_argument(
        "--wait-for-build", type=Path, help="Write nothing until this file reports that a running build has ended."
    )
    parser.add_argument(
        "--changed-from",
        help="Accepted for existing callers; validation always covers the complete current source tree.",
    )
    args = parser.parse_args(argv)
    if args.directory_output and not args.prepare_directory:
        parser.error("--directory-output requires --prepare-directory")
    if sys.platform == "win32" and not Path(args.compiler).suffix:
        args.compiler += ".exe"
    prepared_compiler = None
    if args.prepare_directory:
        prepared_compiler = _prepare_directory(Path(args.compiler), args.wait_for_build, args.directory_output)
    else:
        command = [sys.executable, "scripts/build_native_command_program.py", "--compiler", args.compiler]
        # Check Git blobs first; scratch regeneration cannot repair missing PR inputs.
        _run([*command, "--check-public-descriptors"])
        _run(command)
        _run([*command, "--check"])
    # Packaging uses the exact compiler just validated, including cross-target
    # and Windows paths, rather than performing a second host/debug build.
    environment_file = os.environ.get("GITHUB_ENV")
    if environment_file:
        compiler = str(prepared_compiler if prepared_compiler is not None else Path(args.compiler).resolve(strict=True))
        if "\n" in compiler or "\r" in compiler:
            raise ValueError("invalid compiler path for workflow environment")
        with Path(environment_file).open("a", encoding="utf-8") as handle:
            handle.write(f"HOL_GUARD_BUILD_SOURCE_COMPILER={compiler}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
