"""Send immutable offline export bytes to an attested bundled helper."""

from __future__ import annotations

import base64
import re
from pathlib import Path

from .errors import BuilderError
from .io import MAX_INPUT_BYTES, parse_json, read_bytes, sha256
from .models import Discovery, Metadata, load_discovery, validate_metadata
from .offline_authoring_native import OfflineAuthoringOperation, offline_authoring_answer

_REQUEST = "guard.extension-discovery-request.v1"
_REPLY = "guard.extension-discovery-answer.v1"
_OPERATION = OfflineAuthoringOperation(
    feature="extension-cli-discovery-v1",
    command="extension-discovery",
    # Base64 expansion of exactly MAX_INPUT_BYTES plus a bounded metadata envelope.
    request_bytes=4 * ((MAX_INPUT_BYTES + 2) // 3) + 16 * 1024,
    # A previously accepted large inventory can expand when inherited flags are rendered.
    reply_bytes=4 * MAX_INPUT_BYTES,
    failure_code="discovery_native",
    failure_message="The verified native discovery helper did not return a usable response.",
    limit_code="discovery_limit",
    limit_message="Discovery exceeds its byte budget.",
)


def check_request(adapter: str, metadata: Metadata | None, topic_separator: str | None) -> None:
    """Preserve the public diagnostic order before any filesystem access."""
    if adapter == "snapshot":
        if metadata is not None or topic_separator is not None:
            raise BuilderError("snapshot_override", "Snapshot replay does not accept identity or adapter overrides.")
        return
    if metadata is None:
        raise BuilderError("missing_metadata", "Source discovery requires explicit publisher and target metadata.")
    validate_metadata(metadata)
    if topic_separator is not None and adapter != "oclif":
        raise BuilderError("adapter_option", "A topic separator applies only to oclif manifest input.")


def native_discover(
    adapter: str,
    source: Path,
    metadata: Metadata | None,
    *,
    topic_separator: str | None,
) -> Discovery | None:
    """Only actual absence or an attested older runtime permits fallback."""
    # MCP acquisition still uses the existing Python JSON Schema format checks.
    # Rust handles the normalized snapshot format independently.
    if adapter == "mcp":
        return None
    # Argument errors belong to the caller, even if the bundled helper is broken.
    # This preflight is pure: only the selected request reads source bytes.
    check_request(adapter, metadata, topic_separator)
    submitted_digest: str | None = None
    submitted_raw: bytes | None = None

    def request() -> dict[str, object]:
        nonlocal submitted_digest, submitted_raw
        # The native process sees immutable bytes, not the source path.
        raw = read_bytes(source)
        submitted_raw = raw
        submitted_digest = sha256(raw)
        # Only direct Python callers can supply other separators. Keep the
        # Rust adapter's parse-before-separator diagnostic without encoding
        # arbitrary text in an otherwise bounded wire envelope.
        separator = topic_separator
        if adapter == "oclif" and separator not in (None, "", "colon", "space"):
            separator = "invalid"
        return {
            "schemaVersion": _REQUEST,
            "adapter": adapter,
            "metadata": metadata.to_dict() if metadata is not None else None,
            "separator": separator,
            "rawBase64": base64.b64encode(raw).decode("ascii"),
        }

    answer = offline_authoring_answer(_OPERATION, request)
    if answer is None:
        return None
    if submitted_digest is None or answer.get("schemaVersion") != _REPLY:
        raise _OPERATION.failure()
    if set(answer) == {"schemaVersion", "compatibility"}:
        if (
            answer["compatibility"] != "parser_nesting_diagnostic_v1"
            or adapter not in {"snapshot", "cli", "click", "oclif"}
            or submitted_raw is None
        ):
            raise _OPERATION.failure()
        # Native parsing reached its recursion ceiling before complete JSON
        # validation. Only recover the established rejection for these bytes.
        parse_json(submitted_raw)
        raise _OPERATION.failure()
    if set(answer) == {"schemaVersion", "error"}:
        fields = answer["error"]
        if isinstance(fields, dict) and set(fields) == {"code", "message"}:
            code, message = fields["code"], fields["message"]
            if (
                isinstance(code, str)
                and re.fullmatch(r"[a-z][a-z_]{0,63}", code)
                and isinstance(message, str)
                and 1 <= len(message) <= 240
                and all(32 <= ord(char) <= 126 for char in message)
            ):
                raise BuilderError(code, message)
        raise _OPERATION.failure()
    if set(answer) != {"schemaVersion", "discovery"}:
        raise _OPERATION.failure()
    try:
        snapshot = answer["discovery"]
        result = load_discovery(snapshot)
    except BuilderError as error:
        raise _OPERATION.failure() from error
    if result.to_dict() != snapshot or (
        adapter != "snapshot"
        and (adapter != result.adapter or submitted_digest != result.source_sha256 or metadata != result.metadata)
    ):
        raise _OPERATION.failure()
    return result
