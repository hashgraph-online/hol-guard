"""Verify the installed authoring CLI outside its source checkout, without live targets."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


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


def _run(
    command: list[str], root: Path, environment: dict[str, str], expected: int = 0, *, timeout: int = 120
) -> dict[str, object]:
    completed = subprocess.run(
        command, cwd=root, env=environment, capture_output=True, text=True, timeout=timeout, check=False
    )
    if completed.returncode != expected:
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

_DISCOVERY_PROBE = r"""
import hashlib
import io
import json
import shutil
import sys
from contextlib import redirect_stderr, redirect_stdout
from importlib import import_module
from pathlib import Path
from unittest.mock import patch

from codex_plugin_scanner.cli import main

discovery = import_module("codex_plugin_scanner.guard.extension_builder.discover")
discovery_native = import_module("codex_plugin_scanner.guard.extension_builder.discovery_native")
offline_authoring_native = import_module("codex_plugin_scanner.guard.extension_builder.offline_authoring_native")
root = Path(sys.argv[1])
universal = sys.argv[2] == "universal"
sys.argv[0] = "hol-guard"
if not Path(discovery.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
    raise AssertionError("Discovery probe did not import the isolated wheel")
if universal:
    from codex_plugin_scanner.guard.extension_builder.native_source_compiler import (
        _COMPILER_NAME, _MANIFEST_NAME, _NATIVE_PACKAGE,
    )
    for name in (_MANIFEST_NAME, _COMPILER_NAME, "runtime-manifest.json"):
        try:
            (_NATIVE_PACKAGE / name).lstat()
        except FileNotFoundError:
            continue
        raise AssertionError("Universal wheel unexpectedly contains a packaged runtime")

def run(args, route):
    stdout, stderr = io.StringIO(), io.StringIO()
    argv = ["extensions", "generate", *args, "--json"]
    with redirect_stdout(stdout), redirect_stderr(stderr):
        if route == "native":
            with (
                patch.object(discovery, "_discover_python", side_effect=AssertionError("Native discovery fell back")),
                patch.object(discovery, "native_discover", wraps=discovery.native_discover) as dispatched,
            ):
                code = main(argv)
            if dispatched.call_count != 1:
                raise AssertionError("Expected one real bundled discovery dispatch")
        elif route == "compatibility-oracle":
            # This branch creates same-version Python reference bytes only.
            with patch.object(discovery, "native_discover", return_value=None):
                code = main(argv)
        else:
            # Actual product route, not a mock response. Fresh MCP must not
            # enter the native adapter; on the universal wheel replay may
            # probe capability but can only use Python after package absence.
            is_fresh_mcp = args[:2] == ["--from", "mcp"]
            if not is_fresh_mcp and not universal:
                raise AssertionError("Unexpected request for installed Python routing")
            with (
                patch.object(discovery, "_discover_python", wraps=discovery._discover_python) as legacy,
                patch.object(
                    discovery_native, "offline_authoring_answer", wraps=discovery_native.offline_authoring_answer,
                ) as transport,
                patch.object(
                    offline_authoring_native, "_run_native_process",
                    side_effect=AssertionError("Compatibility discovery started a native process"),
                ),
            ):
                code = main(argv)
            if legacy.call_count != 1 or transport.call_count != (0 if is_fresh_mcp else 1):
                raise AssertionError("Installed Python discovery selected the wrong transport route")
    return code, stdout.getvalue(), stderr.getvalue()

def files(directory):
    return {p.relative_to(directory).as_posix(): p.read_bytes()
            for p in directory.rglob("*") if p.is_file()}

def compare(adapter, source, target, flags, route, expected_error=None):
    original = source.read_bytes()
    args = ["--from", adapter, "--input", str(source), "--output", str(target), *flags]
    expected = run(args, "compatibility-oracle" if route == "native" else "python")
    code, stdout, _ = expected
    if expected_error is not None:
        if code != 2 or json.loads(stdout)["error"]["code"] != expected_error or target.exists():
            raise AssertionError(f"{adapter}: compatibility result did not match the refusal contract")
        if route == "native" and (run(args, "native") != expected or target.exists()):
            raise AssertionError(f"{adapter}: native refusal changed diagnostics or output")
        if source.read_bytes() != original:
            raise AssertionError(f"{adapter}: refusal changed its source input")
        return json.loads(stdout)["error"]
    if code != 0 or not target.is_dir():
        raise AssertionError(f"{adapter}: compatibility generation failed")
    before = files(target)
    if "discovery.json" not in before:
        raise AssertionError(f"{adapter}: missing discovery snapshot")
    if route == "native":
        shutil.rmtree(target)
        if run(args, "native") != expected or files(target) != before:
            raise AssertionError(f"{adapter}: native discovery changed CLI output or kit bytes")
    if source.read_bytes() != original:
        raise AssertionError(f"{adapter}: discovery changed its input")
    return before

def hashes(contents):
    return {name: hashlib.sha256(content).hexdigest() for name, content in contents.items()}

def write(label, data):
    p = root / f"{label}.input"
    payload = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode("utf-8")
    p.write_bytes(payload)
    return p

fixtures = [
    ("cli", "cli", {"schemaVersion":"guard.cli-surface.v1","commands":[{"path":["docs","show"],
        "description":"Read a café note."},{"path":["docs","list"]}]}, []),
    ("help", "help", b"Usage: fixture-docs COMMAND\r\n\r\nCommands:\r\n  list  List notes\r\n", []),
    ("click", "click", {"command":{"params":[],"commands":{"list":{"params":[]}}}}, []),
    ("oclif-colon", "oclif", {"commands":{"docs:show":{"aliases":["docs:read"]},"docs:list":{}}},
        ["--topic-separator", "colon"]),
    ("oclif-space", "oclif", {"commands":{"docs:show":{"aliases":["docs:read"]},"docs:list":{}}},
        ["--topic-separator", "space"]),
    ("mcp", "mcp", {"tools":[{"name":"list_notes","inputSchema":{"type":"object",
        "properties":{"sample":{"type":"integer","default":7**255}}},"annotations":{"readOnlyHint":True}}]}, []),
]
ident = ["--slug", "fixture-docs", "--publisher", "fixture", "--homepage", "https://example.test/guide"]
cli_flags = [*ident, "--executable", "fixture-docs"]
mcp_flags = [*ident, "--launcher", "npx", "--package", "@example/fixture-docs"]
report = []
refusals = [
    ("cli-schema", "cli", {"schemaVersion":"fixture.unsupported.v1","commands":[]}, cli_flags, "cli_surface"),
    ("click-shape", "click", {"command":{"commands":{}}}, cli_flags, "click_shape"),
    ("mcp-shape", "mcp", {"tools":[{"name":"list_notes","inputSchema":{"type":"array"}}]}, mcp_flags, "mcp_schema"),
]
for label, adapter, data, flags in fixtures:
    if universal and adapter != "mcp":
        continue
    src = write(label, data)
    kit = root / f"{label}-kit"
    fresh_route = "python" if adapter == "mcp" else "native"
    replay_route = "python" if universal else "native"
    contents = compare(adapter, src, kit, [*(mcp_flags if adapter == "mcp" else cli_flags), *flags], fresh_route)
    replay = compare("snapshot", kit / "discovery.json", root / f"{label}-replay", [], replay_route)
    if replay != contents:
        raise AssertionError(f"{adapter}: replay changed the kit bytes")
    report.append({
        "example": label, "adapter": adapter, "files": len(contents),
        "freshRoute": fresh_route, "replayRoute": replay_route,
        "fileSha256": hashes(contents), "replayFileSha256": hashes(replay),
    })
    if adapter == "mcp":
        altered = json.loads(contents["discovery.json"])
        altered["digest"] = "0" * 64
        refusals.append(("mcp-replay-binding", "snapshot", altered, [], "discovery_digest"))

matched_refusals = {}
for label, adapter, data, flags, code in refusals:
    if universal and adapter not in ("mcp", "snapshot"):
        continue
    route = "python" if universal or adapter == "mcp" else "native"
    matched_refusals[label] = compare(adapter, write(label, data), root / f"{label}-kit", flags, route, code)
result = {"examples": report, "matchedRefusals": matched_refusals}
if not universal:
    # Exercise the installed request and reply pipes independently of the kit
    # compiler. Inventory sizes are documented; padding is a harmless label.
    from codex_plugin_scanner.guard.extension_builder.io import MAX_INPUT_BYTES, canonical_json
    from codex_plugin_scanner.guard.extension_builder.models import Metadata

    inventory = {
        "schemaVersion": "guard.cli-surface.v1",
        "flags": [f"--flag-{index:03}-" + "x" * 53 for index in range(128)],
        "commands": [{"path": [f"docs-{index}"]} for index in range(256)],
    }
    inventory["commands"][0]["description"] = ""
    compact = lambda row: json.dumps(row, separators=(",", ":")).encode("ascii")
    inventory["commands"][0]["description"] = "x" * (MAX_INPUT_BYTES - len(compact(inventory)))
    raw = compact(inventory)
    if len(raw) != MAX_INPUT_BYTES:
        raise AssertionError("Discovery fixture did not fill its documented input budget")
    source = write("large-discovery", raw)
    metadata = Metadata(
        "cli", "fixture-docs", "Fixture Docs", "fixture", "Fixture",
        "https://example.test/guide", executable="fixture-docs",
    )
    with patch.object(discovery, "native_discover", return_value=None):
        expected = discovery.discover("cli", source, metadata)
    caps = []
    run_native = offline_authoring_native._run_native_process

    def track_process(path, args, **kwargs):
        output = run_native(path, args, **kwargs)
        if args == ("extension-discovery",) and output is not None:
            caps.append((kwargs["output_limit"], len(output.encode("utf-8"))))
        return output

    with (
        patch.object(discovery, "_discover_python", side_effect=AssertionError("Large native discovery fell back")),
        patch.object(offline_authoring_native, "_run_native_process", side_effect=track_process),
    ):
        actual = discovery.discover("cli", source, metadata)
    if len(caps) != 1 or not MAX_INPUT_BYTES < caps[0][1] <= caps[0][0]:
        raise AssertionError("Large inventory did not exercise the bounded native reply pipe")
    rendered = canonical_json(actual.to_dict()).encode("utf-8")
    if rendered != canonical_json(expected.to_dict()).encode("utf-8") or source.read_bytes() != raw:
        raise AssertionError("Large installed native discovery changed the snapshot or input")
    result["largeTransport"] = {
        "inputBytes": len(raw), "replyBytes": caps[0][1],
        "snapshotSha256": hashlib.sha256(rendered).hexdigest(),
    }
print(json.dumps(result))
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
    universal_discovery_baseline: Path | None = None,
) -> dict[str, object]:
    binary = python.with_name("hol-guard.exe" if os.name == "nt" else "hol-guard")
    with tempfile.TemporaryDirectory(prefix="guard-builder-install-") as temporary:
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
        if discovery_only or universal_discovery_baseline is not None:
            mode = "bundled" if discovery_only else "universal"
            if (mode == "universal") != wheel.name.endswith("-py3-none-any.whl"):
                raise AssertionError("The wheel filename does not match the requested discovery check")
            discovery = _run(
                [str(python), "-I", "-c", _DISCOVERY_PROBE, str(root), mode],
                root,
                environment,
                timeout=300,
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
    args = parser.parse_args()
    result = verify(
        args.python.absolute(),
        args.wheel.resolve(),
        args.source_root.resolve(),
        listing_only=args.listing_only,
        discovery_only=args.discovery_only,
        universal_discovery_baseline=args.universal_discovery_baseline,
    )
    content = json.dumps(result, indent=2, sort_keys=True) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(content, encoding="utf-8")
    print(content, end="")


if __name__ == "__main__":
    main()
