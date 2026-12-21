"""Packed JSON wire helpers for resident artifact risk requests.

Sensitivity decisions and the request-context query protocol are owned by
Rust. The host retains only the lossless packing format and the error types
used by the artifact-risk adapter.
"""

from __future__ import annotations

import base64
import gzip


class NativeContentSensitivityError(RuntimeError, ValueError):
    """Missing, expired or unbound native authority; callers must fail closed."""


class NativeContentSensitivityDeadlineError(NativeContentSensitivityError):
    """The caller's absolute transport budget expired."""


# Bodies over this size cross the transport as gzip-packed JSON the resident
# bounds and unpacks (``guard_command::content_sensitivity::decode_input``).
PACK_THRESHOLD_BYTES = 128 * 1024


def pack_json_body(body_bytes: bytes) -> dict[str, object]:
    """The lossless packed wire form of an encoded JSON body."""

    return {
        "packed_json_gzip_v1": base64.b64encode(gzip.compress(body_bytes, compresslevel=1, mtime=0)).decode("ascii"),
        "decoded_bytes": len(body_bytes),
    }
