"""Offline authoring commands, dispatched before Guard state initialization."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import TextIO

from ..extension_builder.errors import BuilderError
from ..extension_builder.io import canonical_json, object_value, read_json
from .inventory_list_commands import configure_inventory_list_parser

_METADATA_FLAGS = (
    "slug",
    "name",
    "publisher",
    "publisher_name",
    "homepage",
    "upstream_version",
    "executable",
    "launcher",
    "package",
    "license",
    "description",
)
_HANDOFF_TIMEOUT_SECONDS = 1_500


def configure_extension_builder_parser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "extensions", help="Generate and review extension contributions from offline metadata"
    )
    commands = parser.add_subparsers(dest="extension_builder_command", required=True)
    list_parser = commands.add_parser("list", help="List the plugins and extensions in the local Guard inventory")
    configure_inventory_list_parser(list_parser)
    generate = commands.add_parser("generate", help="Compile an offline inventory into a new contribution kit")
    source = generate.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--from",
        dest="source_adapter",
        choices=("cli", "help", "click", "oclif", "mcp", "snapshot", "openapi", "manifest", "secret-provider"),
    )
    source.add_argument(
        "--from-tools",
        metavar="COMMAND",
        help="With --browser: start this MCP server once, read its live tool list and confirm each tool's action",
    )
    generate.add_argument(
        "--input", type=Path, help="Local exported inventory, discovery snapshot, or provider metadata"
    )
    destination = generate.add_mutually_exclusive_group(required=True)
    destination.add_argument(
        "--output", type=Path, help="New kit directory or draft file; existing outputs are not overwritten"
    )
    destination.add_argument(
        "--artifact-dir",
        type=Path,
        help="Secret-provider contribution root; writes manifest, trust binding, fixture, docs and test skeleton",
    )
    generate.add_argument("--review", type=Path, help="Explicit review bound to this discovery snapshot")
    for name in _METADATA_FLAGS:
        generate.add_argument("--" + name.replace("_", "-"))
    generate.add_argument(
        "--cloud",
        action="store_true",
        help="Draft a cloud action pack from an OpenAPI document or MCP tool list; --output names a new file",
    )
    generate.add_argument(
        "--browser",
        action="store_true",
        help="Draft a browser driver profile from an MCP tool list; --output names a new file",
    )
    generate.add_argument(
        "--provider",
        action="store_true",
        help="Draft recorded responses for a provider manifest (--from manifest); --output names a new file",
    )
    generate.add_argument(
        "--secret-provider",
        action="store_true",
        help="Draft a default-off secret-provider manifest; --output names a new file",
    )
    generate.add_argument("--server", help="MCP server name the --browser driver matches")
    generate.add_argument(
        "--gate-output",
        type=Path,
        help="New file for the --browser benign gate rows; defaults to <output stem>.gate-rows.json",
    )
    generate.add_argument("--host", help="API host for --cloud drafts; required for MCP tool lists")
    generate.add_argument("--auth-mode", choices=("none", "oauth2", "api-key"), help="Auth mode for MCP --cloud drafts")
    generate.add_argument(
        "--topic-separator", choices=("colon", "space"), help="oclif invocation topic separator; defaults to colon"
    )
    validate = commands.add_parser(
        "validate", help="Rebuild a kit and verify every byte without importing generated code"
    )
    validate.add_argument(
        "kit",
        type=Path,
        help="Kit directory, or a pack, profile or manifest file with --cloud, --browser or --provider",
    )
    validate.add_argument("--cloud", action="store_true", help="Validate a cloud action pack and run its fixtures")
    validate.add_argument("--browser", action="store_true", help="Compile a browser driver profile as a contribution")
    validate.add_argument(
        "--provider", action="store_true", help="Run the provider conformance checks on a provider manifest"
    )
    validate.add_argument(
        "--secret-provider", action="store_true", help="Validate a secret-provider manifest without connecting"
    )
    validate.add_argument(
        "--gate-rows",
        type=Path,
        help="Benign gate rows for a --browser profile (a row array or the gate fixture), or the gate for --provider",
    )
    validate.add_argument(
        "--recordings", type=Path, help="Recorded responses for a --provider manifest (default: the fixture path)"
    )
    diff = commands.add_parser("diff", help="Compare valid kits; exit 1 when their inventories or reviews differ")
    diff.add_argument("previous", type=Path)
    diff.add_argument("current", type=Path)
    apply = commands.add_parser("apply", help="Plan native source integration; writing requires --write")
    apply.add_argument("kit", type=Path)
    apply.add_argument("--repo", type=Path, required=True, help="HOL Guard source checkout")
    apply.add_argument("--write", action="store_true", help="Explicitly apply the inspected source changes")
    apply.add_argument("--expected-plan", help="Require the plan digest from a previous inspection")
    handoff = commands.add_parser(
        "handoff", help="Check command-extension inputs and generated projections before opening a pull request"
    )
    handoff.add_argument("--source", type=Path, required=True, help="Canonical command source JSON")
    handoff.add_argument("--fixture", type=Path, required=True, help="Portable command fixture JSON")
    handoff.add_argument(
        "--repo", type=Path, default=Path("."), help="HOL Guard checkout containing generated projections"
    )
    handoff.add_argument("--compiler", type=Path, help="Use an already-built native source compiler")
    for command in (generate, validate, diff, apply, handoff):
        command.add_argument("--json", action="store_true", help="Emit a deterministic JSON result")


def _one_mode(args: argparse.Namespace) -> None:
    if sum(bool(getattr(args, mode, False)) for mode in ("cloud", "browser", "provider", "secret_provider")) > 1:
        raise BuilderError("builder_mode", "Choose one of --cloud, --browser, --provider or --secret-provider.")


def _generate(args: argparse.Namespace) -> dict[str, object]:
    from ..extension_builder.discover import discover
    from ..extension_builder.io import read_json
    from ..extension_builder.kit import build_kit, write_kit
    from ..extension_builder.models import Metadata
    from ..extension_builder.review import default_review, load_review

    _one_mode(args)
    if args.artifact_dir is not None and not args.secret_provider:
        raise BuilderError("builder_mode", "--artifact-dir requires --secret-provider.")
    if args.secret_provider:
        from .extension_builder_secret_provider import generate_secret_provider_manifest

        return generate_secret_provider_manifest(args)
    if args.input is None:
        raise BuilderError("missing_input", "Provide --input for extension discovery.")
    if args.provider:
        from .extension_builder_provider import generate_provider_recordings

        return generate_provider_recordings(args)
    if args.source_adapter == "manifest":
        raise BuilderError("provider_source", "A provider manifest drafts recorded responses; add --provider.")
    if args.browser:
        from .extension_builder_browser import generate_browser_draft

        return generate_browser_draft(args)
    if args.cloud:
        from .extension_builder_cloud import generate_cloud_draft

        return generate_cloud_draft(args)
    if args.source_adapter == "openapi":
        raise BuilderError("cloud_source", "OpenAPI input drafts a cloud action pack; add --cloud.")
    metadata: Metadata | None = None
    if args.source_adapter == "snapshot":
        if any(getattr(args, name) is not None for name in _METADATA_FLAGS):
            raise BuilderError("snapshot_override", "Snapshot replay does not accept identity overrides.")
    else:
        if not all(getattr(args, name) for name in ("slug", "publisher", "homepage")):
            raise BuilderError("missing_metadata", "Provide --slug, --publisher, and --homepage for source discovery.")
        kind = "mcp" if args.source_adapter == "mcp" else "cli"
        if kind == "cli" and not args.executable:
            raise BuilderError("missing_metadata", "CLI discovery requires an explicit --executable basename.")
        if kind == "mcp" and (not args.launcher or not args.package):
            raise BuilderError("missing_metadata", "MCP discovery requires --launcher and --package identity.")
        metadata = Metadata(
            kind=kind,
            slug=args.slug,
            name=args.name or args.slug,
            publisher_id=args.publisher,
            publisher_name=args.publisher_name or args.publisher,
            homepage=args.homepage,
            upstream_version=args.upstream_version or "unspecified",
            executable=args.executable or "",
            launcher=args.launcher or "",
            package=args.package or "",
            license=args.license or "",
            description=args.description or "",
        )
    discovery = discover(args.source_adapter, args.input, metadata, topic_separator=args.topic_separator)
    review = load_review(read_json(args.review), discovery) if args.review is not None else default_review(discovery)
    kit = build_kit(discovery, review)
    write_kit(kit, args.output)
    return {**kit.summary(), "generated": True}


def _handoff(args: argparse.Namespace) -> dict[str, object]:
    source = object_value(read_json(args.source), code="source_shape")
    if source.get("schema") != "guard.command-extension-source.v1":
        raise BuilderError("source_schema", "Source must use guard.command-extension-source.v1.")
    extension = object_value(source.get("extension"), code="source_shape")
    extension_id = extension.get("extension_id")
    if not isinstance(extension_id, str) or not extension_id.startswith("command."):
        raise BuilderError("source_identity", "Source must declare a command.* extension ID.")
    try:
        repo = args.repo.resolve(strict=True)
        source_path = args.source.resolve(strict=True)
        fixture_path = args.fixture.resolve(strict=True)
    except OSError as exc:
        raise BuilderError("repository_path", "Repository, source, and fixture paths must exist.") from exc
    expected_source = repo / "contributions" / "command-sources" / f"{extension_id}.json"
    expected_fixture = repo / "tests" / "fixtures" / f"command-source-{extension_id.removeprefix('command.')}.v1.json"
    if source_path != expected_source or fixture_path != expected_fixture:
        raise BuilderError("canonical_paths", "Source and fixture must use their canonical repository paths.")
    bindings = repo / "contracts" / "extensions" / "trust"
    if not bindings.is_dir():
        raise BuilderError("trust_shape", "Repository authored trust bindings are missing.")
    from ..runtime.extension_trust import trust_binding_index

    try:
        trust_class = trust_binding_index(bindings).get(extension_id)
    except (OSError, ValueError) as exc:
        raise BuilderError("trust_shape", "Repository trust bindings are invalid.") from exc
    if trust_class is None:
        raise BuilderError("missing_external_trust", "The extension needs a reviewed external trust binding.")
    if trust_class != "external":
        raise BuilderError("trust_class", "External contributions must remain in the reviewed external trust class.")
    script = repo / "scripts" / "prepare_extension_contribution.py"
    if script.is_symlink() or not script.is_file():
        raise BuilderError("repository_layout", "Repository preparation tooling is unavailable.")
    command = [
        sys.executable,
        str(script),
        "--check",
        "--source",
        str(source_path),
        "--fixture",
        str(fixture_path),
    ]
    if args.compiler is not None:
        command.extend(("--compiler", str(args.compiler)))
    try:
        completed = subprocess.run(
            command,
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=_HANDOFF_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BuilderError("handoff_validation", "Native handoff validation could not be completed.") from exc
    if completed.returncode:
        raise BuilderError("handoff_validation", "Native source or generated-projection validation failed.")
    try:
        validation = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise BuilderError("handoff_validation", "Native handoff validation produced an invalid result.") from exc
    if (
        not isinstance(validation, dict)
        or validation.get("ok") is not True
        or validation.get("checked") is not True
        or validation.get("targetCommandsExecuted") != 0
    ):
        raise BuilderError("handoff_validation", "Native handoff validation did not complete safely.")
    return {
        "contributionId": extension_id,
        "readyForPullRequest": True,
        "targetCommandsExecuted": 0,
    }


def _operate(args: argparse.Namespace) -> dict[str, object]:
    from ..extension_builder.kit import diff_kits, load_kit
    from ..extension_builder.repository_write import apply_kit
    from ..extension_builder.validation import SHA_PATTERN, token

    command = args.extension_builder_command
    if command == "generate":
        return _generate(args)
    if command == "handoff":
        return _handoff(args)
    if command == "validate":
        _one_mode(args)
        if args.provider:
            from .extension_builder_provider import validate_provider_manifest

            return validate_provider_manifest(args.kit, args.recordings, args.gate_rows)
        if args.secret_provider:
            from .extension_builder_secret_provider import validate_secret_provider_manifest

            if args.recordings is not None or args.gate_rows is not None:
                raise BuilderError("builder_mode", "--recordings and --gate-rows do not apply to --secret-provider.")
            return validate_secret_provider_manifest(args.kit)
        if args.recordings is not None:
            raise BuilderError("builder_mode", "--recordings only applies to --provider.")
        if args.browser:
            from .extension_builder_browser import validate_browser_driver

            return validate_browser_driver(args.kit, args.gate_rows)
        if args.cloud:
            from .extension_builder_cloud import validate_cloud_pack

            return validate_cloud_pack(args.kit)
        return {**load_kit(args.kit).summary(), "validated": True}
    if command == "diff":
        return diff_kits(load_kit(args.previous), load_kit(args.current))
    if command == "apply":
        if args.expected_plan is not None:
            token(args.expected_plan, pattern=SHA_PATTERN, maximum=64)
        return apply_kit(load_kit(args.kit), args.repo, write=args.write, expected_plan=args.expected_plan)
    raise BuilderError("unknown_command", "Unsupported extension authoring command.")


def _emit(result: dict[str, object], command: str, output: TextIO) -> None:
    if command == "apply":
        print(
            "Applied source changes." if result["written"] else "Source integration plan. Nothing has been written.",
            file=output,
        )
        for item in result["files"] if isinstance(result["files"], list) else []:
            if isinstance(item, dict):
                print("A source change was prepared. Use --json for bounded details.", file=output)
        print("The plan digest is available in --json output.", file=output)
    elif command == "diff":
        print("Kits differ." if result["changed"] else "Kits are identical.", file=output)
        print("Diff details are available in --json output.", file=output)
    elif command in ("generate", "validate") and result.get("provider"):
        from .extension_builder_provider import emit_provider_summary

        emit_provider_summary(command, result, output)
    elif command in ("generate", "validate") and result.get("browser"):
        from .extension_builder_browser import emit_browser_summary

        emit_browser_summary(command, result, output)
    elif command == "generate" and result.get("cloud"):
        from .extension_builder_cloud import emit_cloud_summary

        emit_cloud_summary(result, output)
    elif command == "generate" and result.get("secret_provider"):
        print("Drafted a default-off secret-provider manifest.", file=output)
        print("Replace synthetic endpoint metadata, then run extensions validate --secret-provider.", file=output)
    elif command == "validate" and result.get("secret_provider"):
        verdict = "passes" if result.get("passed") else "fails"
        print(f"Secret-provider manifest {verdict}.", file=output)
        if result.get("passed") is not True:
            print("Use --json for the bounded validation diagnostic codes.", file=output)
    elif command == "validate" and result.get("cloud"):
        print("Validated the cloud action pack.", file=output)
    elif command == "handoff":
        print("Contribution handoff is ready.", file=output)
        print("Source, fixture, external trust mapping, and generated projections agree.", file=output)
        print("No target was executed and active protection was not changed.", file=output)
    else:
        verb = "Generated" if command == "generate" else "Validated"
        print(f"{verb} the extension contribution.", file=output)
        print("No target was executed and active protection was not changed.", file=output)
        print("Inspect report.json and review.json before contributing.", file=output)


def run_extension_builder_command(args: argparse.Namespace, *, output_stream: TextIO | None = None) -> int:
    output = output_stream if output_stream is not None else sys.stdout
    try:
        if getattr(args, "from_tools", None) is not None:
            from .extension_builder_browser import run_live_browser_draft

            _one_mode(args)
            return run_live_browser_draft(args)
        result = _operate(args)
    except BuilderError as exc:
        if args.json:
            print(canonical_json(exc.to_dict()), end="", file=output)
        else:
            print(f"{exc.code}: extension builder request was refused.", file=sys.stderr)
        return exc.exit_code
    except OSError:
        error = BuilderError(
            "filesystem_error", "An authoring filesystem operation failed; inspect the destination before retrying."
        )
        if args.json:
            print(canonical_json(error.to_dict()), end="", file=output)
        else:
            print(str(error), file=sys.stderr)
        return error.exit_code
    except KeyboardInterrupt:
        return 130
    if args.json:
        from .render import emit_guard_payload

        emit_guard_payload("extensions", result, True, output_stream=output)
    else:
        _emit(result, args.extension_builder_command, output)
    if args.extension_builder_command == "diff" and result.get("changed"):
        return 1
    return 1 if result.get("provider") and result.get("passed") is False else 0
