"""Private host finalization wrapper: exact two-step callback evidence."""

import base64
import hashlib
import json

from codex_plugin_scanner.guard.strict_json_pairs import unique_json_object as unique

from .native_mcp_discovery_callbacks import proof


def reject_constant(_):
    raise ValueError("Nonfinite native response")


SCHEMA = "guard.scanner-mcp-discovery-final.v1"
MAX_WIRE = 2 * 1024 * 1024


def _bound(call, request):
    wire = json.dumps(request, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(wire) > MAX_WIRE:
        raise ValueError("Native discovery final request exceeds bound")
    raw = call(wire)
    if not isinstance(raw, bytes) or len(raw) > MAX_WIRE:
        raise ValueError("Native discovery final response exceeds bound")
    response = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)
    if (
        not isinstance(response, dict)
        or set(response) != {"schema", "request_sha256", "body"}
        or response["schema"] != SCHEMA
        or response["request_sha256"] != hashlib.sha256(wire).hexdigest()
    ):
        raise ValueError("Native discovery final response binding invalid")
    body = response["body"]
    if not isinstance(body, dict) or body.get("operation") != request["operation"]:
        raise ValueError("Native discovery final response invalid")
    return body


def finalize(
    call,
    state,
    capture,
    name,
    returncode,
    timed_out,
    stderr,
    attempted_modern,
    origin=None,
):
    if len(capture) > 256 * 1024 or len(stderr) > 8 * 1024 * 1024:
        raise ValueError("Capture exceeds historic bound")
    # Diagnostic bytes never cross the native helper transport. Only their
    # exact observed count and digest enter its evidence.
    evidence = {
        "schema": SCHEMA,
        "state": state,
        "capture_base64": base64.b64encode(capture).decode("ascii"),
        "attempted_modern": attempted_modern,
        "server_name": name,
        "returncode": returncode,
        "timed_out": timed_out,
        "stderr_bytes": len(stderr),
        "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
        "origin": origin,
    }
    prepared = _bound(call, {"operation": "prepare", "evidence": evidence})
    verdict = proof(prepared)
    finished = _bound(call, {"operation": "finish", "evidence": evidence, "verdict": verdict})
    if (
        set(finished) != {"operation", "evidence_sha256", "result"}
        or finished["evidence_sha256"] != verdict["evidence_sha256"]
    ):
        raise ValueError("Native discovery callback receipt mismatch")
    result = finished["result"]
    if (
        not isinstance(result, dict)
        or set(result) != {"cases", "trace"}
        or not isinstance(result["cases"], list)
        or not isinstance(result["trace"], dict)
    ):
        raise ValueError("Native discovery result shape invalid")
    trace = result["trace"]
    if (
        type(trace.get("captured_stdout_bytes")) is not int
        or trace["captured_stdout_bytes"] != len(capture)
        or type(trace.get("captured_stderr_bytes")) is not int
        or trace["captured_stderr_bytes"] != len(stderr)
        or type(trace.get("returncode")) is not type(returncode)
        or trace.get("returncode") != returncode
        or trace.get("timed_out") is not timed_out
        or trace.get("command") != []
        or trace.get("redacted") is not True
    ):
        raise ValueError("Native capture facts mismatch")
    return result
