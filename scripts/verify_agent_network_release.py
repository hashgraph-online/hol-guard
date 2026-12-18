#!/usr/bin/env python3
"""Small deterministic release gate for the alpha capability boundary."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ALPHA = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)a([1-9][0-9]*)$")
RUNTIME_CARGO_FEATURE = "--features=hol-guard-runtime/agent_network_mls"
ELIGIBILITY_KEY = "network_alpha_eligible"
SETTINGS_KEY = "experimental_agent_networks_enabled"


def canonical_alpha(version: str) -> bool:
    match = ALPHA.fullmatch(version)
    if match is None:
        return False
    return all(part == "0" or not part.startswith("0") for part in match.groups())


def eligible(version: str, build_sha: str) -> bool:
    return canonical_alpha(version) and bool(re.fullmatch(r"[0-9a-f]{40}", build_sha))


def runtime_cargo_feature(version: str, build_sha: str) -> str:
    return RUNTIME_CARGO_FEATURE if eligible(version, build_sha) else ""


def verify_worker(runtime: Path, *, expected_alpha: bool) -> None:
    """Check the embedded worker directly, independently of Dashboard visibility."""
    frames = [
        {"id": 1, "command": {"op": "init", "domain": "release-check"}},
        {"id": 2, "command": {"op": "network_context_status", "package_id": "example"}},
        {"id": 3, "command": {"op": "source_revision", "source": "local"}},
    ]
    result = subprocess.run(
        [str(runtime.resolve(strict=True)), "__guard-cigar-worker", "--broker"],
        input="".join(json.dumps(frame) + "\n" for frame in frames),
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    hello, query, local = (json.loads(line)["outcome"] for line in result.stdout.splitlines())
    if local["status"] != "ok" or local["result"]["version"] != "0":
        raise ValueError("local context unavailable after Cluster context denial")
    features = {key for key in hello["result"]["capabilities"] if key.startswith("network_context_")}
    expected = {"network_context_quarantine.v1", "network_context_source_admission.v1"}
    if features != (expected if expected_alpha else set()):
        raise ValueError("wrong Cluster context capabilities for the release channel")
    if query.get("error") != "AccessDenied" or query.get("dispatched") is not expected_alpha:
        raise ValueError("unexpected Cluster context dispatch or access to an unreviewed package")


def verify_runtime(runtime: Path, *, expected_alpha: bool) -> None:
    verify_worker(runtime, expected_alpha=expected_alpha)
    with tempfile.TemporaryDirectory(prefix="guard-network-release-") as directory:
        home = Path(directory)
        for enabled in (False, True):
            if enabled:
                config = home / "config.toml"
                config.touch(mode=0o600, exist_ok=False)
                config.write_text(f"{SETTINGS_KEY} = true\n", encoding="utf-8")
            request = {"schema": "guard-config-load.v1", "guard_home": directory}
            result = subprocess.run(
                [str(runtime.resolve(strict=True)), "guard-config-load", "--stdin"],
                input=json.dumps(request),
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            response = json.loads(result.stdout)
            if response.get("ok") is not True:
                raise ValueError("native settings load failed")
            settings = response["config"]["native_settings"]
            if expected_alpha:
                if settings.get(ELIGIBILITY_KEY) is not True or settings.get(SETTINGS_KEY) is not enabled:
                    raise ValueError("alpha runtime does not enforce the Agent Clusters opt-in")
            elif ELIGIBILITY_KEY in settings or SETTINGS_KEY in settings:
                raise ValueError("Agent Clusters settings exposed in an ineligible runtime")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--build-sha", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--cargo-feature", action="store_true")
    mode.add_argument("--runtime", type=Path)
    args = parser.parse_args()
    if args.cargo_feature:
        print(runtime_cargo_feature(args.version, args.build_sha))
        return 0
    allowed = eligible(args.version, args.build_sha)
    if args.runtime is not None:
        try:
            verify_runtime(args.runtime, expected_alpha=allowed)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
            print(f"Agent Clusters native release check failed: {error}", file=sys.stderr)
            return 1
        print(f"Agent Clusters native release check passed (alpha={str(allowed).lower()})")
        return 0
    print("agent_network_alpha_eligible=true" if allowed else "agent_network_alpha_eligible=false")
    return 0 if allowed else 1


if __name__ == "__main__":
    sys.exit(main())
