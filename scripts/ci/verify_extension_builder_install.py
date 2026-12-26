"""Verify the installed authoring CLI outside its source checkout, without live targets."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

DISCOVERY_SHARDS = {
    "cli": ("cli",),
    "help": ("help",),
    "cli-schema": ("cli-schema",),
    "cli-reviewed": ("cli-reviewed",),
    "click": ("click", "click-shape"),
    "oclif-colon": ("oclif-colon",),
    "oclif-space": ("oclif-space",),
    "mcp": ("mcp", "mcp-shape", "mcp-replay-binding"),
    "large": ("large-transport",),
}


def _environment(home: Path) -> dict[str, str]:
    environment = os.environ.copy()
    for name in tuple(environment):
        # Guard variables include development compiler and runtime overrides,
        # which would bypass the packaged identity this check exists to prove.
        if name in {"PYTHONPATH", "PYTHONHOME"} or name.startswith(("COV_CORE_", "COVERAGE_", "HOL_GUARD_")):
            environment.pop(name)
    home.mkdir()
    environment.update({"HOME": str(home), "USERPROFILE": str(home), "PYTHONDONTWRITEBYTECODE": "1"})
    return environment


_REVIEWED_FAILURE_PREFIX = "discovery probe: reviewed-failure "
_REVIEWED_FAILURE_KEYS = frozenset({"exit", "projections", "cli_code", "resident_code", "stderr_present"})


def _reviewed_failure(line: str) -> str | None:
    """Keep the probe's allowlisted reviewed-failure reason, and nothing else."""

    if not line.startswith(_REVIEWED_FAILURE_PREFIX):
        return None
    fields = set()
    for field in line[len(_REVIEWED_FAILURE_PREFIX) :].split(" "):
        key, separator, value = field.partition("=")
        if not separator or key not in _REVIEWED_FAILURE_KEYS or key in fields:
            return None
        if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value) is None:
            return None
        fields.add(key)
    return line if fields == _REVIEWED_FAILURE_KEYS else None


def _timeout_progress(stderr: str | bytes | None) -> str:
    """Retain bounded, privacy-safe milestones and watchdog stack frames."""

    if isinstance(stderr, bytes):
        stderr = stderr.decode("ascii", errors="replace")
    progress = []
    failures = []
    frames = []
    for line in (stderr or "").splitlines():
        if re.fullmatch(r"discovery probe: [a-z0-9-]{1,32} (start|done)", line):
            progress.append(line)
            continue
        failure = _reviewed_failure(line)
        if failure is not None:
            failures.append(failure)
            continue
        frame = re.fullmatch(
            r'\s*File "([^"\r\n]+)", line ([0-9]{1,7}) in ([a-zA-Z_][a-zA-Z_0-9]{0,79}|<module>)', line
        )
        if frame is None:
            continue
        # Never print the absolute filename or arbitrary CLI/stderr values.
        filename = re.split(r"[/\\]", frame[1])[-1]
        if filename in _WATCHDOG_MODULES:
            frames.append(f"discovery stack: {filename}:{frame[2]} {frame[3]}")
    return "\n".join([*progress[-12:], *failures[-4:], *frames[-48:]])


_WATCHDOG_MODULES = frozenset(
    {
        "<string>",
        "threading.py",
        "subprocess.py",
        "contextlib.py",
        "native_source_compiler.py",
        "native_reviewed_invocation_bindings.py",
        "native_resident_client.py",
        "native_resident_client_pool.py",
        "native_resident_stream.py",
        "native_context.py",
        "native_execution.py",
        "hook_launcher_transport.py",
        "native_resident_client_windows.py",
        "native_resident_windows.py",
        "native_process_stop_scope.py",
        "native_runtime.py",
        "native_binary_identity.py",
        "native_executable_root.py",
        "lifecycle.py",
        "bundle_baseline.py",
        "kit.py",
        "review.py",
        "review_invocations.py",
        "cli.py",
        "generate.py",
        "win32.py",
    }
)


def _run(
    command: list[str],
    root: Path,
    environment: dict[str, str],
    expected: int = 0,
    *,
    timeout: int = 120,
    discovery_probe: bool = False,
) -> dict[str, object]:
    try:
        completed = subprocess.run(
            command, cwd=root, env=environment, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as error:
        progress = _timeout_progress(error.stderr)
        detail = "\n" + progress if progress else ""
        raise RuntimeError(f"Installed authoring check exceeded {timeout} seconds.{detail}") from None
    if completed.returncode != expected:
        if discovery_probe:
            # A completed watchdog dump can contain the same absolute paths
            # and private child output as a timed-out one.
            progress = _timeout_progress(completed.stderr)
            detail = "\n" + progress if progress else ""
            raise RuntimeError(f"Installed authoring check exited {completed.returncode}, expected {expected}.{detail}")
        raise RuntimeError(
            f"Installed authoring check exited {completed.returncode}, expected {expected}.\n"
            f"{completed.stdout[-4000:]}\n{completed.stderr[-4000:]}"
        )
    result = json.loads(completed.stdout)
    if not isinstance(result, dict):
        raise ValueError("Installed authoring command did not return a JSON object")
    return result


def _source_copy(source: Path, target: Path) -> None:
    for name in ("contracts", "contributions"):
        shutil.copytree(source / name, target / name)
    for name in (
        "pyproject.toml",
        "scripts/release/stage_guard_cloud_review_artifacts.py",
    ):
        destination = target / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, destination)


_LISTING_PROBE = """
import io
import json
import sys
from pathlib import Path
from unittest.mock import patch

from codex_plugin_scanner.guard.extension_builder import listing_cli
from codex_plugin_scanner.guard.extension_builder.kit import load_kit
from codex_plugin_scanner.guard.extension_builder.listing import listing_template

kit = Path(sys.argv[1])
metadata = load_kit(kit).discovery.metadata
expected = listing_template(metadata)
before = {path.relative_to(kit): path.read_bytes() for path in kit.rglob("*") if path.is_file()}
output = io.StringIO()
with patch.object(listing_cli, "listing_template", side_effect=AssertionError("Native listing not selected")):
    if listing_cli.main([str(kit)], output=output):
        raise AssertionError("Installed listing command failed")
if output.getvalue() != expected:
    raise AssertionError("Native listing bytes differ from the compatibility implementation")
if before != {path.relative_to(kit): path.read_bytes() for path in kit.rglob("*") if path.is_file()}:
    raise AssertionError("Listing changed the contribution kit")
print(json.dumps({"extensionId": json.loads(output.getvalue())["extensionId"]}))
"""


def _example(
    python: Path,
    binary: Path,
    source: Path,
    root: Path,
    environment: dict[str, str],
    kind: str,
    *,
    listing_only: bool = False,
) -> dict[str, object]:
    examples = source / "docs/guard/extension-builder/examples"
    filenames = {"cli": "cli-surface.json", "mcp": "mcp-tools.json"}
    inventory = root / filenames[kind]
    shutil.copyfile(examples / filenames[kind], inventory)
    kit = root / f"{kind}-kit"
    identity = ["--executable", "builder-install-demo"]
    if kind == "mcp":
        identity = ["--launcher", "npx", "--package", "@example/builder-install-demo"]
    base = [str(binary), "extensions"]
    started = time.perf_counter()
    generated = _run(
        [
            *base,
            "generate",
            "--from",
            kind,
            "--input",
            str(inventory),
            "--output",
            str(kit),
            "--slug",
            "builder-install-demo",
            "--publisher",
            "community.example",
            "--homepage",
            "https://example.test/builder-install-demo",
            *identity,
            "--json",
        ],
        root,
        environment,
    )
    validated = _run([*base, "validate", str(kit), "--json"], root, environment)
    if generated["revisionDigest"] != validated["revisionDigest"] or generated["reviewedOperations"] != 0:
        raise AssertionError("Installed generation and validation disagree")
    listing = _run([str(python), "-I", "-c", _LISTING_PROBE, str(kit)], root, environment)
    if listing != {"extensionId": generated["contributionId"]}:
        raise AssertionError("Installed listing identity differs from the generated kit")
    if listing_only:
        return {"kind": kind, "contributionId": generated["contributionId"], "nativeListing": True}
    replay = root / f"{kind}-replay"
    _run(
        [
            *base,
            "generate",
            "--from",
            "snapshot",
            "--input",
            str(kit / "discovery.json"),
            "--output",
            str(replay),
            "--json",
        ],
        root,
        environment,
    )
    difference = _run([*base, "diff", str(kit), str(replay), "--json"], root, environment)
    if difference["changed"] is not False:
        raise AssertionError("Installed snapshot replay changed its artifacts")
    checkout = root / f"{kind}-checkout"
    _source_copy(source, checkout)
    plan = _run([*base, "apply", str(kit), "--repo", str(checkout), "--json"], root, environment)
    if (
        plan["written"] is not False
        or (checkout / "contributions/authoring" / str(generated["contributionId"])).exists()
    ):
        raise AssertionError("An integration plan unexpectedly wrote files")
    written = _run(
        [
            *base,
            "apply",
            str(kit),
            "--repo",
            str(checkout),
            "--write",
            "--expected-plan",
            str(plan["planDigest"]),
            "--json",
        ],
        root,
        environment,
    )
    repeated = _run([*base, "apply", str(kit), "--repo", str(checkout), "--write", "--json"], root, environment)
    if written["written"] is not True or any(item["action"] != "unchanged" for item in repeated["files"]):
        raise AssertionError("Installed integration is not idempotent")
    return {
        "kind": kind,
        "operations": generated["discoveredOperations"],
        "revisionDigest": generated["revisionDigest"],
        "elapsedSeconds": round(time.perf_counter() - started, 4),
        "generated": True,
        "validated": True,
        "identicalReplay": True,
        "idempotentApply": True,
    }


def _maximum_inventory(binary: Path, root: Path, environment: dict[str, str]) -> dict[str, object]:
    inventory = root / "maximum.json"
    inventory.write_text(
        json.dumps(
            {
                "schemaVersion": "guard.cli-surface.v1",
                "commands": [{"path": [f"operation{i}"]} for i in range(256)],
            }
        ),
        encoding="utf-8",
    )
    kit = root / "maximum-kit"
    base = [str(binary), "extensions"]
    started = time.perf_counter()
    generated = _run(
        [
            *base,
            "generate",
            "--from",
            "cli",
            "--input",
            str(inventory),
            "--output",
            str(kit),
            "--slug",
            "builder-maximum-demo",
            "--executable",
            "builder-maximum-demo",
            "--publisher",
            "community.example",
            "--homepage",
            "https://example.test/maximum",
            "--json",
        ],
        root,
        environment,
    )
    generation = time.perf_counter() - started
    started = time.perf_counter()
    _run([*base, "validate", str(kit), "--json"], root, environment)
    validation = time.perf_counter() - started
    if generated["discoveredOperations"] != 256:
        raise AssertionError("Maximum supported inventory was truncated")
    return {
        "operations": 256,
        "generationSeconds": round(generation, 4),
        "validationSeconds": round(validation, 4),
        "measurement": "One installed CLI wall-clock sample, including process startup; not a latency guarantee.",
    }


def verify(
    python: Path,
    wheel: Path,
    source: Path,
    *,
    listing_only: bool = False,
    discovery_only: bool = False,
    discovery_shard: str | None = None,
    universal_discovery_baseline: Path | None = None,
) -> dict[str, object]:
    if discovery_shard is not None and not discovery_only:
        raise ValueError("A discovery shard requires bundled discovery mode")
    binary = python.with_name("hol-guard.exe" if os.name == "nt" else "hol-guard")
    # On Windows a process that is still exiting can hold the folder open. The checks are done by
    # then, so the leftover does not fail them.
    with tempfile.TemporaryDirectory(
        prefix="guard-builder-install-", ignore_cleanup_errors=os.name == "nt"
    ) as temporary:
        root = Path(temporary).resolve()
        environment = _environment(root / "home")
        if listing_only or discovery_only or universal_discovery_baseline is not None:
            environment["HOL_GUARD_TEST_LOOPBACK_EGRESS_ONLY"] = "1"
        identity = _run(
            [
                str(python),
                "-I",
                "-c",
                "import json; import codex_plugin_scanner.guard.extension_builder as builder; "
                "print(json.dumps({'path': builder.__file__, 'version': builder.BUILDER_VERSION}))",
            ],
            root,
            environment,
        )
        package = Path(str(identity["path"])).resolve()
        environment_root = python.parent.parent.resolve()
        if not package.is_relative_to(environment_root) or package.is_relative_to(source):
            raise AssertionError("Authoring was imported from source instead of the isolated installed wheel")
        asset = "listing-metadata.v1.json"
        canonical = source / "rust/crates/guard-command/src/listing_schemas" / asset
        installed = package.with_name(asset)
        if not installed.is_file() or installed.read_bytes() != canonical.read_bytes():
            raise AssertionError("Installed listing metadata differs from the native compiler's canonical asset")
        if discovery_only or universal_discovery_baseline is not None:
            mode = "bundled" if discovery_only else "universal"
            if (mode == "universal") != wheel.name.endswith("-py3-none-any.whl"):
                raise AssertionError("The wheel filename does not match the requested discovery check")
            probe = Path(__file__).with_name("extension_discovery_install_probe.py.txt").read_text(encoding="utf-8")
            discovery = _run(
                [
                    str(python),
                    "-I",
                    "-c",
                    probe,
                    str(root),
                    mode,
                    json.dumps(DISCOVERY_SHARDS[discovery_shard] if discovery_shard else None),
                ],
                root,
                environment,
                timeout=300,
                discovery_probe=True,
            )
            if list((root / "home").glob(".hol-guard*")):
                raise AssertionError("Offline discovery initialized Guard state")
            schema_version = "guard.extension-discovery-install-evidence.v1"
            if universal_discovery_baseline is not None:
                baseline = json.loads(universal_discovery_baseline.read_text(encoding="utf-8"))
                if baseline.get("schemaVersion") != schema_version or baseline.get("mode") != "bundled":
                    raise AssertionError("Universal discovery requires bundled discovery CI evidence")
                bundled_mcp = [x for x in baseline["examples"] if x["adapter"] == "mcp"]
                if len(bundled_mcp) != 1 or len(discovery["examples"]) != 1:
                    raise AssertionError("Expected one MCP kit from each installed wheel")
                expected = dict(bundled_mcp[0])
                universal_mcp = dict(discovery["examples"][0])
                if expected.pop("freshRoute", None) != "python" or expected.pop("replayRoute", None) != "native":
                    raise AssertionError("Bundled MCP proof did not use Python discovery and native replay")
                if (universal_mcp.pop("freshRoute", None), universal_mcp.pop("replayRoute", None)) != (
                    "python",
                    "python",
                ):
                    raise AssertionError("Universal MCP proof did not use Python for both modes")
                if universal_mcp != expected:
                    raise AssertionError("Universal wheel MCP kit bytes differ from the bundled wheel")
                bundled_errors = baseline["matchedRefusals"]
                if discovery["matchedRefusals"] != {
                    key: bundled_errors[key] for key in ("mcp-shape", "mcp-replay-binding")
                }:
                    raise AssertionError("Universal and bundled MCP refusal diagnostics differ")
            return {
                "schemaVersion": schema_version,
                "mode": mode,
                "wheelSha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
                **discovery,
            }
        listing_schema = _run(
            [
                str(python),
                "-I",
                "-c",
                "import json; from codex_plugin_scanner.guard.extension_builder.listing import listing_schema; "
                "print(json.dumps({'schemaVersion': listing_schema()['properties']['schemaVersion']['const']}))",
            ],
            root,
            environment,
        )
        if listing_schema != {"schemaVersion": "guard.extension-listing.v3"}:
            raise AssertionError("Installed wheel did not include the current extension listing schema")
        results = [
            _example(python, binary, source, root, environment, kind, listing_only=listing_only)
            for kind in ("cli", "mcp")
        ]
        maximum = None if listing_only else _maximum_inventory(binary, root, environment)
        if list((root / "home").glob(".hol-guard*")):
            raise AssertionError("Offline authoring initialized Guard state")
    if listing_only:
        return {"schemaVersion": "guard.extension-listing-install-evidence.v1", "examples": results}
    return {
        "schemaVersion": "guard.extension-builder-install-evidence.v1",
        "passed": True,
        "builderVersion": identity["version"],
        "platform": platform.platform(),
        "python": platform.python_version(),
        "wheelSha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
        "examples": results,
        "maximumInventory": maximum,
        "sourceFallback": False,
        "guardStateCreated": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", type=Path, required=True)
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--listing-only", action="store_true", help="Check listing bytes for both installed kit kinds")
    mode.add_argument("--discovery-only", action="store_true", help="Check bundled offline discovery and replay parity")
    mode.add_argument(
        "--universal-discovery-baseline",
        type=Path,
        help="Verify compiler-free MCP discovery against the bundled discovery evidence JSON",
    )
    parser.add_argument("--discovery-shard", choices=tuple(DISCOVERY_SHARDS))
    args = parser.parse_args()
    if args.discovery_shard and not args.discovery_only:
        parser.error("--discovery-shard requires --discovery-only")
    result = verify(
        args.python.absolute(),
        args.wheel.resolve(),
        args.source_root.resolve(),
        listing_only=args.listing_only,
        discovery_only=args.discovery_only,
        discovery_shard=args.discovery_shard,
        universal_discovery_baseline=args.universal_discovery_baseline,
    )
    content = json.dumps(result, indent=2, sort_keys=True) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(content, encoding="utf-8")
    print(content, end="")


if __name__ == "__main__":
    main()
