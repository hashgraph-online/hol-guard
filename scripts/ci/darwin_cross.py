#!/usr/bin/env python3
"""Compile a macOS program on Linux and leave only the final link to a Mac.

A hosted Linux runner compiles the runtime faster and more evenly than a hosted
Mac, but only a Mac has Apple's linker and system libraries. Cargo runs this file
as the linker for the macOS target. It writes a bundle where the program would
be: the linker's arguments with every file they name. ``link`` then runs the same
command on a Mac.

The few C libraries are compiled by Zig, which carries the macOS C headers.

Only ordinary pull requests use this. A program that ships is built on a Mac.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import shlex
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path

TARGET = "aarch64-apple-darwin"
# The oldest macOS that runs on Apple silicon, which is also Rust's default.
OLDEST_MACOS = "11.0"
ARGUMENTS = "arguments.json"
# Stands for the folder the bundle is unpacked into.
HERE = "{bundle}"
OUTPUT = "{output}"
# Off macOS the build script of libproc makes no bindings. The crate ships ready
# ones, which this flag selects.
CARGO_OPTIONS = (
    "-Zprofile-rustflags",
    "--config",
    'profile.release.package.libproc.rustflags=["--cfg","docsrs"]',
)


class BundleError(Exception):
    """The linker command names something a Mac would not have."""


def install_tools(directory: Path) -> None:
    """Write the programs Cargo calls to compile, archive and link for macOS."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "sdk").mkdir(exist_ok=True)
    # The compiler gives a linker named "ld" arguments that "cc" does not take.
    for name in ("cc", "ar", "linker"):
        tool = directory / name
        command = shlex.join([sys.executable, str(Path(__file__).resolve()), name])
        tool.write_text(f'#!/bin/sh\nexec {command} "$@"\n', encoding="utf-8")
        tool.chmod(0o755)


def environment(base: Mapping[str, str], directory: Path) -> dict[str, str]:
    """Send Cargo to the tools. The options above need an unstable Cargo feature."""
    return {
        **base,
        "CC_aarch64_apple_darwin": str(directory / "cc"),
        "AR_aarch64_apple_darwin": str(directory / "ar"),
        "CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER": str(directory / "linker"),
        # Without an existing folder here, the compiler looks for Xcode.
        "SDKROOT": str(directory / "sdk"),
        "MACOSX_DEPLOYMENT_TARGET": OLDEST_MACOS,
        "RUSTC_BOOTSTRAP": "1",
        # There is no program to strip until the Mac has linked it.
        "CARGO_PROFILE_RELEASE_STRIP": "none",
    }


def compiler_arguments(arguments: Sequence[str]) -> list[str]:
    """Name the platform the way Zig does, in place of the Apple compiler's options."""
    kept = ["-target", f"aarch64-macos.{OLDEST_MACOS}", "-mcpu=apple_m1", "-fno-sanitize=undefined"]
    remaining = iter(arguments)
    for argument in remaining:
        if argument in ("-arch", "-isysroot", "-target"):
            next(remaining)
        elif not argument.startswith(("--target=", "-mmacosx-version-min=", "-mmacos-version-min=")):
            kept.append(argument)
    return kept


def expand(arguments: Sequence[str]) -> Iterator[str]:
    """Replace response files, which hold a long command's arguments, by their content."""
    for argument in arguments:
        if argument.startswith("@"):
            yield from expand(shlex.split(Path(argument[1:]).read_text(encoding="utf-8")))
        else:
            yield argument


def portable(arguments: Sequence[str], add: Callable[[Path], str]) -> tuple[list[str], Path]:
    """Return the arguments with bundled files in place of local ones, and the output path."""
    kept: list[str] = []
    output: Path | None = None
    remaining = expand(arguments)
    for argument in remaining:
        if argument == "-o":
            output = Path(next(remaining))
            kept += ["-o", OUTPUT]
        elif argument in ("-isysroot", "-L"):
            # The Mac uses its own libraries, and Rust packs static ones in its crates.
            next(remaining)
        elif not argument.startswith("-L"):
            parts = [f"{HERE}/{add(Path(part))}" if Path(part).is_file() else part for part in argument.split(",")]
            missing = [part for part in parts if part.startswith("/")]
            if missing:
                raise BundleError(f"the linker command names a path that is not a file: {missing[0]}")
            kept.append(",".join(parts))
    if output is None:
        raise BundleError("the linker command names no output")
    return kept, output


def bundle(arguments: Sequence[str]) -> Path:
    """Write the linker's arguments and files where it would have written the program."""
    names: dict[Path, str] = {}

    def add(path: Path) -> str:
        return names.setdefault(path.resolve(), f"{len(names)}-{path.name}")

    kept, output = portable(arguments, add)
    text = json.dumps(kept).encode()
    with tarfile.open(output, "w") as archive:
        entry = tarfile.TarInfo(ARGUMENTS)
        entry.size = len(text)
        archive.addfile(entry, io.BytesIO(text))
        for path, name in names.items():
            archive.add(path, arcname=name)
    return output


def link(archive: Path, output: Path) -> int:
    """Run the bundled command with this machine's linker, and leave out symbol tables."""
    with tempfile.TemporaryDirectory() as directory:
        with tarfile.open(archive) as opened:
            opened.extractall(directory, filter="data")
        arguments = json.loads((Path(directory) / ARGUMENTS).read_text(encoding="utf-8"))
        command = [argument.replace(HERE, directory).replace(OUTPUT, str(output)) for argument in arguments]
        return subprocess.run(["cc", *command, "-Wl,-S,-x"], check=False).returncode


def main(argv: Sequence[str]) -> int:
    name, *rest = argv
    if name == "link":
        parser = argparse.ArgumentParser(description="Link a bundle on a Mac.")
        parser.add_argument("--bundle", type=Path, required=True)
        parser.add_argument("--output", type=Path, required=True)
        options = parser.parse_args(rest)
        return link(options.bundle, options.output)
    if name == "linker":
        try:
            bundle(rest)
        except (BundleError, OSError) as error:
            print(f"error: {error}", file=sys.stderr)
            return 1
        return 0
    zig = os.environ["HOL_GUARD_CI_ZIG"]
    os.execv(zig, [zig, name, *(compiler_arguments(rest) if name == "cc" else rest)])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
