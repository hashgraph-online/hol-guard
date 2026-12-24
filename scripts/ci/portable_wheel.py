"""Find a portable wheel that was built from the same source as a native runtime.

An ordinary pull request builds the portable wheel once, on Linux. The Windows
package may start from that wheel only when the policy data inside it names the
Windows runtime's own commit and command engine. Otherwise this prints nothing
and the caller builds the wheel itself. ``build_native_hol_guard_wheel.py``
checks the same identities again before it seals the package.
"""

from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

# The repository root, not scripts/: there, scripts/ci would hide the ci package.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.native_wheel_metadata import PREFIX, binding


def matching_wheel(directory: Path, *, source_sha: str, engine: str) -> Path | None:
    """Return the only portable wheel in ``directory`` if it matches the runtime."""
    wheels = sorted(directory.glob("hol_guard-*-py3-none-any.whl")) if directory.is_dir() else []
    if len(wheels) != 1:
        return None
    try:
        with zipfile.ZipFile(wheels[0]) as archive:
            entries = {name: archive.read(name) for name in archive.namelist() if name.startswith(PREFIX)}
        bound = binding(entries, source_sha=source_sha, engine=engine)
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        print(f"the portable wheel does not match this runtime: {error}", file=sys.stderr)
        return None
    return wheels[0] if bound is not None else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--engine", required=True)
    args = parser.parse_args(argv)
    wheel = matching_wheel(args.directory, source_sha=args.source_sha, engine=args.engine)
    if wheel is not None:
        print(wheel)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
