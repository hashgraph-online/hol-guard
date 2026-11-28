"""``hol-guard integrations``: the conformance kit here, the provider routes in a sibling module.

``conformance`` runs the provider conformance kit on one manifest.

The native runtime reads the manifest, finds the provider's recorded responses and the benign gate
in the checkout that holds it (or the paths given), and runs the five checks. Nothing is written and
no provider is called. This module only parses the arguments, sends one request and prints the
answer.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TextIO

from ...argparse_utils import FriendlyArgumentParser

_NATIVE_TIMEOUT_SECONDS = 60.0


class IntegrationsCommandError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def configure_guard_integrations_parser(
    guard_subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    from .integrations_providers_command import configure_provider_subcommands

    parser = guard_subparsers.add_parser("integrations", help="Connect, test and check provider integrations")
    commands = parser.add_subparsers(dest="integrations_command", required=True, parser_class=FriendlyArgumentParser)
    conformance = commands.add_parser(
        "conformance",
        help="Run the provider conformance checks on a manifest and its recorded responses",
    )
    conformance.add_argument("manifest", help="Path to the provider integration manifest")
    conformance.add_argument(
        "--recordings",
        help="Recorded responses (default: tests/fixtures/provider_integrations/<slug>/recordings.json)",
    )
    conformance.add_argument(
        "--gate", help="Benign gate file (default: tests/fixtures/benign_false_positive_gate.json)"
    )
    conformance.add_argument("--json", action="store_true", help="Print the native answer as JSON")
    configure_provider_subcommands(commands)
    secret_conformance = commands.add_parser(
        "secret-conformance",
        help="Validate a secret-provider manifest without connecting to its provider",
    )
    secret_conformance.add_argument("manifest", help="Path to the secret-provider manifest")
    secret_conformance.add_argument("--json", action="store_true", help="Print the native answer as JSON")


def run_integrations_command(
    args: argparse.Namespace,
    *,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
) -> int:
    stream = output_stream if output_stream is not None else sys.stdout
    errors = error_stream if error_stream is not None else sys.stderr
    if getattr(args, "integrations_command", None) not in {"conformance", "secret-conformance"}:
        from .integrations_providers_command import run_provider_command

        return run_provider_command(args, output_stream=stream, error_stream=errors)
    as_json = bool(getattr(args, "json", False))
    try:
        result = _secret_conformance(args) if args.integrations_command == "secret-conformance" else _conformance(args)
    except IntegrationsCommandError as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": {"code": exc.code, "message": str(exc)}}), file=stream)
        else:
            print(f"{exc.code}: {exc}", file=errors)
        return 2
    if as_json:
        # codeql[py/clear-text-logging-sensitive-data]
        # The native response is reduced to closed conformance metadata before this point.
        print(json.dumps(result, sort_keys=True), file=stream)
    else:
        _print(result, stream)
    return 0 if result.get("passed") is True else 1


def _absolute(value: object) -> str | None:
    return None if value is None else str(Path(str(value)).expanduser().absolute())


def _conformance(args: argparse.Namespace) -> dict[str, object]:
    request: dict[str, object] = {"manifest": _absolute(args.manifest)}
    for key in ("recordings", "gate"):
        path = _absolute(getattr(args, key, None))
        if path is not None:
            request[key] = path
    reply = _native_request(json.dumps(request, separators=(",", ":")))
    if reply.get("ok") is not True:
        error = reply.get("error")
        error = error if isinstance(error, dict) else {}
        message = str(error.get("message") or "The conformance checks could not run.")
        raise IntegrationsCommandError(str(error.get("code") or "provider_conformance"), message)
    return _safe_conformance_result(reply)


def _secret_conformance(args: argparse.Namespace) -> dict[str, object]:
    request = {"manifest": _absolute(args.manifest)}
    reply = _native_request(json.dumps(request, separators=(",", ":")), command="secret-provider-conformance")
    if reply.get("ok") is not True:
        error = str(reply.get("error") or "secret_provider_conformance")
        raise IntegrationsCommandError(error, "The secret-provider manifest could not be checked.")
    return {
        "passed": reply.get("passed") is True,
        "local_enablement_required": reply.get("local_enablement_required") is True,
        "problems": ["provider_manifest_validation_failed"]
        if isinstance(reply.get("problems"), list) and reply.get("problems")
        else [],
    }


def _safe_conformance_result(reply: dict[str, object]) -> dict[str, object]:
    """Keep native conformance output metadata-only before it reaches a terminal or JSON."""
    provider = reply.get("provider_id")
    safe_provider = provider if isinstance(provider, str) and provider.startswith("provider.") else "The manifest"
    checks: list[dict[str, object]] = []
    raw_checks = reply.get("checks")
    for raw_check in raw_checks if isinstance(raw_checks, list) else []:
        if not isinstance(raw_check, dict):
            continue
        check_id = raw_check.get("id")
        safe_id = (
            check_id
            if isinstance(check_id, str)
            and check_id in {"compile", "recordings", "share-set", "no-added-prompt", "bounded-prompt"}
            else "provider_check"
        )
        raw_problems = raw_check.get("problems")
        problems = []
        for problem in raw_problems if isinstance(raw_problems, list) else []:
            if isinstance(problem, str) and "no recording answers unknown" in problem:
                problems.append("no recording answers unknown")
            elif isinstance(problem, str):
                problems.append("provider response problem")
        checks.append({"id": safe_id, "passed": raw_check.get("passed") is True, "problems": problems})
    raw_recordings = reply.get("recordings")
    raw_corpus_rows = reply.get("corpus_rows")
    recordings = raw_recordings if isinstance(raw_recordings, int) else 0
    corpus_rows = raw_corpus_rows if isinstance(raw_corpus_rows, int) else 0
    return {
        "provider_id": safe_provider,
        "passed": reply.get("passed") is True,
        "recordings": recordings,
        "corpus_rows": corpus_rows,
        "checks": checks,
    }


def _native_request(line: str, *, command: str = "provider-conformance") -> dict[str, object]:
    from ..native_runtime import _run_native_process, native_runtime_status

    status = native_runtime_status()
    if not status.available or not status.compatible or status.identity is None:
        raise IntegrationsCommandError("native_runtime_unavailable", "The HOL Guard native runtime is required.")
    output = _run_native_process(
        status.identity.path,
        (command, "--stdin"),
        input_text=line,
        timeout_seconds=_NATIVE_TIMEOUT_SECONDS,
    )
    try:
        reply = json.loads(output or "")
    except json.JSONDecodeError as exc:
        raise IntegrationsCommandError("provider_conformance", "The native runtime did not answer.") from exc
    if not isinstance(reply, dict):
        raise IntegrationsCommandError("provider_conformance", "The native runtime returned an invalid answer.")
    return reply


def _print(result: dict[str, object], stream: TextIO) -> None:
    provider_value = result.get("provider_id")
    provider = provider_value if isinstance(provider_value, str) else "Secret-provider manifest"
    if "local_enablement_required" in result or "problems" in result:
        verdict = "passes" if result.get("passed") is True else "fails"
        print(f"{provider} {verdict}.", file=stream)  # codeql[py/clear-text-logging-sensitive-data]
        problems = result.get("problems")
        for problem in problems if isinstance(problems, list) else []:
            if isinstance(problem, str):
                print(f"  FAIL  {problem}", file=stream)  # codeql[py/clear-text-logging-sensitive-data]
        return
    if "passed" not in result:
        # codeql[py/clear-text-logging-sensitive-data]
        print(f"{provider} secret-provider manifest passes.", file=stream)
        return
    verdict = "passes" if result.get("passed") is True else "fails"
    print(
        f"{provider} {verdict} conformance "
        f"({result.get('recordings')} recordings, {result.get('corpus_rows')} benign browser rows).",
        file=stream,  # codeql[py/clear-text-logging-sensitive-data]
    )
    checks = result.get("checks")
    for check in checks if isinstance(checks, list) else []:
        if not isinstance(check, dict):
            continue
        mark = "pass" if check.get("passed") is True else "FAIL"
        print(f"  {mark}  {check.get('id')}", file=stream)  # codeql[py/clear-text-logging-sensitive-data]
        problems = check.get("problems")
        for problem in problems if isinstance(problems, list) else []:
            print(f"        {problem}", file=stream)  # codeql[py/clear-text-logging-sensitive-data]
