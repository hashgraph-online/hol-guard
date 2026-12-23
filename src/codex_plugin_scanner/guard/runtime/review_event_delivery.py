"""Validation and projection of immutable Review outbox events."""

from __future__ import annotations

from dataclasses import dataclass
from typing import cast

_ROW_COLUMNS = (
    "event_schema_version",
    "payload_json",
    "payload_hash",
    "oauth_source",
    "oauth_subject_hash",
    "workspace_id",
    "machine_id",
    "machine_installation_id",
    "event_type",
    "local_request_id",
    "stream_sequence",
    "request_sequence",
    "event_id",
)
_NATIVE_UNAVAILABLE_REASON = "cloud_native_projection_unavailable"


class StoredReviewEventError(ValueError):
    """An outbox row cannot be authenticated or interpreted safely."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason: str = reason


@dataclass(frozen=True)
class StoredReviewEvent:
    continuation_snapshot: dict[str, object] | None
    event_id: str
    event_type: str
    native_replay: bool | None
    payload_hash: str
    payload_json: str
    request_sequence: int
    snapshot: dict[str, object]
    stream_sequence: int
    terminal_fields: dict[str, object]
    wire_event_type: str


def decode_stored_review_event(row: dict[str, object]) -> StoredReviewEvent:
    """Authenticate one stored event natively and return its immutable request snapshot."""

    from ..native_runner_authority import NativeRunnerAuthorityError, native_runner_authority
    from .cloud_request_native import NATIVE_ROW_REFUSAL_CODES

    try:
        answer = native_runner_authority("review_event_decode", {"row": {key: row.get(key) for key in _ROW_COLUMNS}})
    except NativeRunnerAuthorityError as error:
        # A row the resident refuses is quarantined; an outage retries the row.
        if str(error) in NATIVE_ROW_REFUSAL_CODES:
            raise StoredReviewEventError(
                "payload_snapshot_invalid",
                "Stored Review event cannot be decoded natively.",
            ) from error
        raise StoredReviewEventError(
            _NATIVE_UNAVAILABLE_REASON,
            "Native Review event decoding is unavailable; the Review event will be retried.",
        ) from error
    event = answer.get("event")
    if not isinstance(event, dict):
        raise StoredReviewEventError(str(answer.get("reason")), str(answer.get("message")))
    decoded = cast("dict[str, object]", event)
    continuation_snapshot = decoded.get("continuation_snapshot")
    terminal_fields = decoded.get("terminal_fields")
    if (
        "continuation_snapshot" not in decoded
        or (continuation_snapshot is not None and not isinstance(continuation_snapshot, dict))
        or not isinstance(terminal_fields, dict)
    ):
        raise StoredReviewEventError(
            _NATIVE_UNAVAILABLE_REASON,
            "Native Review event decoding returned incomplete continuation data; the Review event will be retried.",
        )
    native_replay = decoded["native_replay"]
    return StoredReviewEvent(
        continuation_snapshot=cast("dict[str, object] | None", continuation_snapshot),
        event_id=str(decoded["event_id"]),
        event_type=str(decoded["event_type"]),
        native_replay=native_replay if isinstance(native_replay, bool) else None,
        payload_hash=str(row["payload_hash"]),
        payload_json=str(row["payload_json"]),
        request_sequence=cast(int, decoded["request_sequence"]),
        snapshot=cast("dict[str, object]", decoded["snapshot"]),
        stream_sequence=cast(int, decoded["stream_sequence"]),
        terminal_fields=cast("dict[str, object]", terminal_fields),
        wire_event_type=str(decoded["wire_event_type"]),
    )
