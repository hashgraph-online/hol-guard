"""Let the packaged runtime read an invited device's setup step directly from stdin."""

import subprocess
import sys
from pathlib import Path

from ..native_recovery_store import recovery_runtime_path


def run_inbox_setup(home: Path, *, hosted: bool = False) -> int:
    mode = "--hosted-stdin" if hosted else "--stdin"
    try:
        result = subprocess.run(
            [recovery_runtime_path(), "cluster-inbox", "--guard-home", str(home), mode],
            stderr=subprocess.DEVNULL,
            timeout=90,
            check=False,
        )
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        print("Could not confirm inbox setup. Check the device in Guard before retrying.", file=sys.stderr)
        return 1
    if result.returncode:
        print("Inbox setup failed. Check the approval and that Guard alpha supports inbox setup.", file=sys.stderr)
        return 1
    return 0
