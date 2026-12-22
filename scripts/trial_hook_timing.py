"""Trial only: hook call time of installed wheels on macOS, in a throwaway home."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import warm_path_probes as probes
import warm_path_services as services
from bench_warm_path_latency import calibrate


def _alive() -> set[int]:
    listing = subprocess.run(["ps", "-axo", "pid="], capture_output=True, text=True, check=True).stdout
    return {int(pid) for pid in listing.split()}


def _ours(baseline: set[int], root: Path) -> set[int]:
    found = subprocess.run(["pgrep", "-f", "--", str(root)], capture_output=True, text=True, check=False).stdout
    return {int(pid) for pid in found.split()} - baseline - {os.getpid(), os.getppid()}


def use_macos_process_helpers() -> None:
    """The shared helpers read a Linux process folder; count only processes that name our own root."""

    services.alive_pids = probes.alive_pids = _alive
    services.guard_pids = _ours
    probes.service_snapshot = lambda baseline, root: {"cpu_s": 0.0, "roles": {}}


def main() -> None:
    use_macos_process_helpers()
    for label, name in (pair.split("=", 1) for pair in sys.argv[1:]):
        binaries = Path(name).absolute() / "bin"
        root = Path(tempfile.mkdtemp(prefix=f"timing-{label}-")).resolve()
        env = probes.clean_env(binaries / "python", root / "home")
        spawn = calibrate(binaries / "python", env)
        result = probes.run_hook_phase(binaries / "hol-guard", env, root, warmup=10, samples=200)
        print(f"TIMING {label}", json.dumps({key: result[key] for key in ("stats_ms", "classes", "non_ok")}))
        print(f"TIMING {label} bare python", json.dumps(spawn), flush=True)


if __name__ == "__main__":
    main()
