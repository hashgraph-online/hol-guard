"""Pure resident wire-envelope schemas and variant matching."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .native_hook_availability import offline_availability

_TRANSPORT = offline_availability()["resident_transport"]
_RESULT_SCHEMAS = {
    "prompt_analyze": "guard-prompt-analyze-result.v1",
    "mcp_stdio_probe": "guard-mcp-stdio-probe-result.v1",
    "contained_node_execute": "guard-contained-node-execute-result.v2",
    "contained_typescript_execute": "guard-contained-typescript-execute-result.v1",
    "contained_package_script_execute": "guard-contained-package-script-execute-result.v1",
    "contained_workspace_write_execute": "guard-contained-workspace-write-execute-result.v1",
    "containment_health_probe": "guard-containment-health-probe-result.v1",
    "contained_execute": "guard-contained-execute-result.v1",
    **_TRANSPORT["schemas"],
    "secret_execute": "guard.secret-exec-result.v1",
}
# Result envelopes that carry more than ``schema`` and ``result``.
_RESULT_KEYS = {
    **{op: frozenset(keys) for op, keys in _TRANSPORT["keys"].items()},
    "contained_node_execute": frozenset({"schema", "result", "refusal"}),
    # Secret execution deliberately returns only child status and redacted
    # metadata. The secret value never crosses this bridge.
    "secret_execute": frozenset({"ok", "schema", "status", "redacted", "binding_digest"}),
}


def _matches_variant(
    reply: Mapping[str, object],
    fields: Mapping[str, object],
    *,
    optional: Mapping[str, object] | None = None,
    nullable: Sequence[str] = (),
    extensible: bool = False,
    alternatives: Mapping[str, object] | None = None,
) -> bool:
    """Require at least one declared alternative and validate all supplied forms."""
    if alternatives is not None and not reply.keys() & alternatives.keys():
        return False
    if not fields.keys() <= reply.keys():
        return False
    for name, value in reply.items():
        if name in fields:
            spec = fields[name]
        elif optional is not None and name in optional:
            if value is None and name in nullable:
                continue
            spec = optional[name]
        elif alternatives is not None and name in alternatives:
            spec = alternatives[name]
            if isinstance(spec, dict):
                if not isinstance(value, dict) or not _matches_variant(value, spec, extensible=extensible):
                    return False
                continue
        elif extensible:
            continue
        else:
            return False
        if isinstance(spec, dict):
            if not isinstance(value, dict) or not _matches_variant(value, spec):
                return False
        elif type(spec) is bool:
            if value is not spec:
                return False
        elif spec == "object?":
            if value is not None and not isinstance(value, dict):
                return False
        elif spec == "null":
            if value is not None:
                return False
        elif spec == "string?":
            if value is not None and not isinstance(value, str):
                return False
        elif spec == "array":
            if not isinstance(value, list):
                return False
        elif spec == "strings":
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                return False
        elif spec == "integer":
            if not isinstance(value, int) or isinstance(value, bool):
                return False
        elif spec == "boolean?":
            if value is not None and not isinstance(value, bool):
                return False
        elif spec == "u64":
            if type(value) is not int or not 0 <= value < 2**64:
                return False
        elif spec == "nonempty":
            if not isinstance(value, str) or not value:
                return False
        elif spec == "object":
            if not isinstance(value, dict):
                return False
        elif spec == "boolean":
            if not isinstance(value, bool):
                return False
        elif not isinstance(value, str) or (spec != "string" and (not isinstance(spec, list) or value not in spec)):
            return False
    return True
