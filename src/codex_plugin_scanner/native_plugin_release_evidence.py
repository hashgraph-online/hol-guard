"""Current release composer transport; only already-public proof fields cross it."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Mapping
from dataclasses import asdict, dataclass

from .plugin_release_evidence import CLAIM, SCHEMA_VERSION, McpServerSurface, RuntimeSupport
from .plugin_release_sbom import SbomSummary

_FEATURE = "native-plugin-release-evidence-v1"
_REQUEST_SCHEMA = "guard.plugin-release-public-facts.v1"
_RESULT_SCHEMA = "guard.plugin-release-evidence-result.v1"
_UNAVAILABLE = "native_plugin_release_evidence_unavailable"
# Standalone native read_stdin_bounded contract (guard-contracts).
_MAX_REQUEST = 6 * 1024 * 1024
# Existing Kit isolated launcher output limit, not a new product size cap.
_MAX_OUTPUT = 16 * 1024 * 1024
_TIMEOUT_SECONDS = 120.0
_PUBLIC_FIELDS = frozenset(
    {
        "repository",
        "commit_sha",
        "ref",
        "workflow_run_id",
        "guard_version",
        "plugin_name",
        "plugin_version",
        "scan_profile",
        "score",
        "grade",
        "max_severity",
        "findings_total",
        "check_passed",
        "check_errors",
        "check_warnings",
        "check_codes",
        "runtimes",
        "skills",
        "commands",
        "agents",
        "hooks",
        "mcp_servers",
        "generated_at",
        "visibility",
        "weighted_score",
        "score_dimensions",
    }
)
_OPTIONAL = ("weighted_score", "score_dimensions", "sbom")


class NativePluginReleaseEvidenceError(ValueError):
    """Selected native evidence composer did not return the bound public document."""


@dataclass(frozen=True)
class NativeReleaseDocument:
    body: str
    sha256: str
    check_passed: bool
    weighted_score: int | None
    supported_runtimes: int


def _invalid() -> NativePluginReleaseEvidenceError:
    return NativePluginReleaseEvidenceError(_UNAVAILABLE)


def _scalar_unicode(value: object) -> bool:
    """Rust accepts Unicode scalar values, not Python's explicit surrogate code units."""
    if isinstance(value, str):
        return not any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)
    if isinstance(value, Mapping):
        return all(_scalar_unicode(key) and _scalar_unicode(item) for key, item in value.items())
    if isinstance(value, (tuple, list)):
        return all(_scalar_unicode(item) for item in value)
    return True


def _public_wire(facts: Mapping[str, object], sbom: SbomSummary | None) -> dict[str, object]:
    # Only the original projector's known public fields. No generic check report,
    # arbitrary object conversion, raw command/args, URLs, headers or scanner payload.
    if set(facts) != _PUBLIC_FIELDS:
        raise _invalid()
    servers, runtimes = facts["mcp_servers"], facts["runtimes"]
    if (
        not isinstance(servers, tuple)
        or any(type(item) is not McpServerSurface for item in servers)
        or not isinstance(runtimes, tuple)
        or any(type(item) is not RuntimeSupport for item in runtimes)
        or (sbom is not None and type(sbom) is not SbomSummary)
    ):
        raise _invalid()
    wire = {"schema": _REQUEST_SCHEMA, **facts}
    wire["mcp_servers"] = [asdict(item) for item in servers]
    wire["runtimes"] = [asdict(item) for item in runtimes]
    wire["sbom"] = None if sbom is None else asdict(sbom)
    for key in _OPTIONAL:
        if wire[key] is None:
            del wire[key]
    return wire


def _serialized(wire: Mapping[str, object]) -> str:
    return json.dumps(wire, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _output_bound(input_bytes: int) -> int:
    # The typed document contains at most four nested containers, all strings
    # already ASCII-escaped in input. Pretty indentation plus separators adds
    # at most O(10) bytes per item, then the body is itself JSON-string escaped.
    # A generous 16x plus fixed envelope overhead safely covers this depth.
    return 16 * input_bytes + 4096


def _reject_noninteger(_value: str) -> object:
    # Every numeric release field is an integer; floats (including exponent
    # overflow) and nonfinite constants are outside the response contract.
    raise _invalid()


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _invalid()
        result[key] = value
    return result


def _response_json(text: str) -> object:
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_noninteger,
            parse_float=_reject_noninteger,
        )
    except NativePluginReleaseEvidenceError:
        raise
    except (TypeError, ValueError, RecursionError) as error:
        raise _invalid() from error


def _bound_document(reply: object, wire: Mapping[str, object], input_text: str) -> NativeReleaseDocument:
    if not isinstance(reply, dict) or set(reply) != {
        "schema",
        "request_sha256",
        "body",
        "sha256",
        "check_passed",
        "weighted_score",
        "supported_runtimes",
    }:
        raise _invalid()
    body, digest = reply["body"], reply["sha256"]
    if (
        reply["schema"] != _RESULT_SCHEMA
        or reply["request_sha256"] != hashlib.sha256(input_text.encode("ascii")).hexdigest()
        or not isinstance(body, str)
        or not body.isascii()
        or not body.endswith("\n")
        or digest != hashlib.sha256(body.encode("ascii")).hexdigest()
    ):
        raise _invalid()
    document = _response_json(body)
    # Only the projected public fields and fixed claim may appear. Verify
    # canonical pretty bytes without using a host-generated body as output.
    expected = {key: value for key, value in wire.items() if key != "schema"}
    expected.update(schema_version=SCHEMA_VERSION, claim=CLAIM, sensitive_content_included=False)
    if not isinstance(document, dict):
        raise _invalid()
    try:
        if _serialized(document) != _serialized(expected):
            raise _invalid()
        if body != json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n":
            raise _invalid()
    except NativePluginReleaseEvidenceError:
        raise
    except (TypeError, ValueError, RecursionError) as error:
        raise _invalid() from error
    check_passed, weighted, supported = reply["check_passed"], reply["weighted_score"], reply["supported_runtimes"]
    if (
        type(check_passed) is not bool
        or check_passed is not wire["check_passed"]
        or (weighted is not None and type(weighted) is not int)
        or weighted != wire.get("weighted_score")
        or type(supported) is not int
        or supported != sum(item["supported"] is True for item in wire["runtimes"])  # type: ignore[union-attr]
    ):
        raise _invalid()
    return NativeReleaseDocument(body, digest, check_passed, weighted, supported)


def compose_if_supported(facts: Mapping[str, object], sbom: SbomSummary | None) -> NativeReleaseDocument | None:
    """None only before dispatch: older standalone lane or exact unsupported wire shape.

    Once a compatible advertised runtime is selected and started, all failures
    are fixed refusals. Never retry through Python after uncertain native output.
    """
    from .guard.native_runtime import _run_native_process_result, native_runtime_status

    # Check Python code units *before* JSON roundtrip can combine explicit
    # surrogate pairs into scalar values and change historic sort/truncation.
    wire = _public_wire(facts, sbom)
    if not _scalar_unicode(wire):
        return None
    # Normalize tuple fields only after checking the actual Python code points.
    input_text = _serialized(wire)
    wire = json.loads(input_text)
    input_bytes = len(input_text)  # ASCII-only representation.
    output_bound = _output_bound(input_bytes)
    if input_bytes > _MAX_REQUEST or output_bound > _MAX_OUTPUT:
        # Historic public reports can exceed the standalone native lane's
        # bounded transport. Use exact pure compatibility before any send;
        # never expose an incomplete release document or discard a field.
        return None
    status = native_runtime_status()
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or _FEATURE not in status.capabilities.features
    ):
        return None
    try:
        completed = _run_native_process_result(
            status.identity.path,
            ("plugin-release-evidence", "--stdin"),
            input_text=input_text,
            timeout_seconds=_TIMEOUT_SECONDS,
            output_limit=output_bound,
            bounded_input_deadline=time.monotonic() + _TIMEOUT_SECONDS,
        )
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        raise _invalid() from error
    if (
        completed.returncode != 0
        or completed.timed_out
        or completed.output_limit_exceeded
        or completed.containment_failed
        or completed.capture_incomplete
    ):
        raise _invalid()
    return _bound_document(_response_json(completed.stdout), wire, input_text)
