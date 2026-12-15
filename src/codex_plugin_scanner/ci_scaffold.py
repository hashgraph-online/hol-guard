"""Set up a local GitHub Actions workflow for the scanner."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from .path_support import read_text_file_within_root

_WORKFLOW_PATH = Path(".github/workflows/plugin-scanner.yml")
_WORKFLOW = """name: Plugin Scanner
on: [pull_request, workflow_dispatch]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@df4cb1c069e1874edd31b4311f1884172cec0e10 # v6
        with:
          persist-credentials: false
      - uses: hashgraph-online/ai-plugin-scanner-action@66a786b6ae4d10838e8e019102e2313e59909e28 # v1.2.824
        with:
          pr_comment: "off"
          fail_on_severity: none
"""


def run_init_ci(repository_dir: str, *, stdout: bool) -> int:
    if stdout:
        print(_WORKFLOW, end="")
        return 0

    try:
        root = Path(repository_dir).resolve(strict=True)
        parent = root
        for component in _WORKFLOW_PATH.parts[:-1]:
            parent /= component
            parent.mkdir(exist_ok=True)
            if parent.is_symlink() or parent.resolve(strict=True) != parent:
                raise OSError(f"Refusing to write through a link at {parent.relative_to(root)}")

        target = root / _WORKFLOW_PATH
        try:
            # Publish the finished file without replacing an existing workflow.
            with TemporaryDirectory(prefix=".plugin-scanner-", dir=parent) as temporary:
                staged = Path(temporary) / target.name
                staged.write_text(_WORKFLOW, encoding="utf-8", newline="\n")
                os.link(staged, target)
        except FileExistsError:
            if read_text_file_within_root(root, target, max_bytes=len(_WORKFLOW.encode())) == _WORKFLOW:
                print(f"{_WORKFLOW_PATH.as_posix()} is already configured.")
                return 0
            raise OSError(f"{_WORKFLOW_PATH.as_posix()} already exists") from None
    except (OSError, UnicodeError, RuntimeError) as exc:
        print(f"Could not set up the scanner workflow: {exc}. Use --stdout to print it for review.", file=sys.stderr)
        return 1

    print(f"Created {_WORKFLOW_PATH.as_posix()}. Commit it to scan pull requests.")
    return 0
