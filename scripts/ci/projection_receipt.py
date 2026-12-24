"""Hand one job's verified projections to the test shards of the same commit.

The evaluator job builds, checks and uploads the generated command projections.
Every test shard used to repeat that work on the same commit with the same
binaries. The evaluator job now also records what it verified: the commit, both
binaries and the SHA-256 of every file in the projection directories. A shard
that holds exactly those bytes has nothing left to prove. Any difference, or no
receipt at all, sends the shard back to the complete preparation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "hol-guard-ci-projection-receipt.v1"
RECEIPT_NAME = "native-projection-receipt.json"
RUNTIME_NAME = "hol-guard-runtime"
# The three directories the evaluator job uploads as one artifact.
DIRECTORIES = (
    "contracts/extensions",
    "docs/guard/extensions",
    "src/codex_plugin_scanner/guard/contracts/data/extensions",
)
# Authored inputs that decide the projections but live outside those directories.
INPUTS = ("contracts", "contributions", "integrations", "rust", "scripts", "spec", "src")
# An artifact overlays the checkout and cannot delete. These are the only files
# preparation removes, so they are the only ones a shard may remove to match.
DESCRIPTOR_DIRECTORY = "contracts/extensions/build-descriptors"
UNAVAILABLE_MARKER = "docs/guard/extensions/extension-artifacts.unavailable.v1.json"


class ReceiptMismatchError(ValueError):
    """The checkout is not the state the evaluator job verified."""


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _files(root: Path) -> dict[str, Path]:
    files = {}
    for directory in DIRECTORIES:
        base = root / directory
        if base.is_symlink() or not base.is_dir():
            raise ReceiptMismatchError(f"projection directory is missing: {directory}")
        for path in base.rglob("*"):
            relative = path.relative_to(root)
            if "__pycache__" in relative.parts:
                continue
            if path.is_symlink():
                raise ReceiptMismatchError(f"projection is a symlink: {relative.as_posix()}")
            if path.is_file():
                files[relative.as_posix()] = path
    return files


def _git(root: Path, *arguments: str) -> str:
    return subprocess.run(
        ["git", *arguments], cwd=root, check=True, capture_output=True, text=True, timeout=60
    ).stdout.strip()


def _inputs_changed(root: Path) -> list[str]:
    """Name authored inputs that differ from the commit, ignoring projections."""
    excluded = [f":(exclude){directory}" for directory in DIRECTORIES]
    listed = _git(root, "status", "--porcelain", "--untracked-files=all", "--", *INPUTS, *excluded)
    return listed.splitlines()


def _identity(root: Path, compiler: Path) -> dict[str, str]:
    return {
        "commit": _git(root, "rev-parse", "HEAD"),
        "compiler_sha256": _sha256(compiler),
        "runtime_sha256": _sha256(compiler.with_name(RUNTIME_NAME)),
    }


def write(root: Path, compiler: Path) -> Path:
    """Record the projections that this job just built and checked."""
    changed = _inputs_changed(root)
    if changed:
        raise ReceiptMismatchError(f"projection inputs differ from the commit: {changed[:5]}")
    receipt = {
        "schema": SCHEMA,
        **_identity(root, compiler),
        "files": {name: _sha256(path) for name, path in sorted(_files(root).items())},
    }
    destination = compiler.with_name(RECEIPT_NAME)
    destination.write_text(json.dumps(receipt, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    return destination


def _removable(name: str) -> bool:
    directory, _, filename = name.rpartition("/")
    descriptor = directory == DESCRIPTOR_DIRECTORY and filename.startswith("command.") and filename.endswith(".json")
    return descriptor or name == UNAVAILABLE_MARKER


def restore(root: Path, compiler: Path) -> int:
    """Match the checkout to the receipt and return the number of proven files.

    Raise when the receipt is absent or describes any other state. Nothing is
    removed until everything else has been proven equal.
    """
    source = compiler.with_name(RECEIPT_NAME)
    if source.is_symlink() or not source.is_file():
        raise ReceiptMismatchError("no projection receipt")
    try:
        receipt = json.loads(source.read_text(encoding="utf-8"))
    except ValueError as error:
        raise ReceiptMismatchError("projection receipt is unreadable") from error
    if not isinstance(receipt, dict) or receipt.get("schema") != SCHEMA:
        raise ReceiptMismatchError("projection receipt has another schema")
    expected = receipt.get("files")
    if not isinstance(expected, dict) or not expected:
        raise ReceiptMismatchError("projection receipt lists no files")
    for field, value in _identity(root, compiler).items():
        if receipt.get(field) != value:
            raise ReceiptMismatchError(f"projection receipt names another {field}")
    changed = _inputs_changed(root)
    if changed:
        raise ReceiptMismatchError(f"projection inputs differ from the commit: {changed[:5]}")
    present = _files(root)
    missing = sorted(expected.keys() - present.keys())
    if missing:
        raise ReceiptMismatchError(f"projections are missing: {missing[:5]}")
    extra = sorted(present.keys() - expected.keys())
    unexpected = [name for name in extra if not _removable(name)]
    if unexpected:
        raise ReceiptMismatchError(f"unexpected files beside the projections: {unexpected[:5]}")
    stale = [name for name, digest in sorted(expected.items()) if _sha256(present[name]) != digest]
    if stale:
        raise ReceiptMismatchError(f"projections differ from the verified bytes: {stale[:5]}")
    for name in extra:
        present[name].unlink()
    return len(expected)


def main(argv: Sequence[str] | None = None) -> int:
    """Write the receipt in the evaluator job, or match a later job's checkout to it."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--restore", action="store_true", help="match this checkout to the receipt, or exit 1")
    args = parser.parse_args(argv)
    if args.restore:
        try:
            count = restore(ROOT, args.compiler)
        except ReceiptMismatchError as error:
            print(f"The checkout does not match the projection receipt: {error}", flush=True)
            return 1
        print(f"Matched {count} files to the projection receipt", flush=True)
        return 0
    try:
        destination = write(ROOT, args.compiler)
    except ReceiptMismatchError as error:
        # Shards without a receipt run the complete preparation themselves.
        print(f"::warning::No projection receipt, every shard prepares its own projections: {error}", flush=True)
        return 0
    print(f"Recorded verified projections in {os.path.relpath(destination, ROOT)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
