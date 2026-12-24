"""Recognize only the finite, schema-less launcher write-uncertainty frame."""

from __future__ import annotations

import json
from typing import cast

from .strict_json_pairs import unique_json_object

# The actual launcher generates a 66-byte compact object. Keep classification
# bounded even if the resident sends an unexpected frame.
_MAX_UNCERTAINTY_FRAME_BYTES = 128


def is_uncertain_delivery_frame(response: bytes) -> bool:
    if len(response) > _MAX_UNCERTAINTY_FRAME_BYTES:
        return False
    try:
        decoded: object = json.loads(response.decode("utf-8"), object_pairs_hook=unique_json_object)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    if not isinstance(decoded, dict):
        return False
    fields = cast(dict[str, object], decoded)
    return (
        fields.keys() == {"error", "retryable"}
        and fields["error"] == "native_evidence_submission_uncertain"
        and fields["retryable"] is False
    )
