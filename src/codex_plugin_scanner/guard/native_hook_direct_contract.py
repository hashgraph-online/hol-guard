"""Wire validation for the Rust direct-hook resident operation."""

from __future__ import annotations

from collections.abc import Mapping

DIRECT_RESULT_SCHEMA = "guard-hook-direct-result.v1"
_WORKER_ROUTES = ("hook_review", "claude_question", "permission_passthrough", "cursor_pretool", "review_without_claim")


def is_valid_direct_result(decoded: Mapping[str, object]) -> bool:
    """Whether a resident reply is the exact direct-hook answer/defer union."""

    if decoded.get("schema") != DIRECT_RESULT_SCHEMA:
        return False
    if set(decoded) == {"schema", "outcome", "edge"}:
        return decoded.get("outcome") == "answer" and isinstance(decoded.get("edge"), dict)
    defer_keys = {"schema", "outcome", "reason"}
    if "worker_route" in decoded:
        route = decoded["worker_route"]
        if not isinstance(route, str) or route not in _WORKER_ROUTES:
            return False
        defer_keys.add("worker_route")
    return set(decoded) == defer_keys and decoded.get("outcome") == "defer" and isinstance(decoded.get("reason"), str)


__all__ = ["DIRECT_RESULT_SCHEMA", "is_valid_direct_result"]
