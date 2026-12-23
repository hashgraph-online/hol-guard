"""Transport-only facts for the resident native review queue."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

from .native_hook_adapter import (
    _MAX_REQUEST_BYTES,
    _REQUEST_TOO_LARGE,
    _STORE_CALL_RESERVE_BYTES,
    NativeHookAdapterError,
    _envelope_facts,
    _request_bytes,
    _without_pass_through_blobs,
)


def native_review_input(
    harness: str,
    payload: Mapping[str, object],
    review: Mapping[str, object],
    *,
    workspace: Path | str | None,
    home_dir: Path | str | None,
    connector_candidate: bool = False,
) -> dict[str, object]:
    """Build transport facts; Rust owns the review query and approval row."""

    limit = _MAX_REQUEST_BYTES - _STORE_CALL_RESERVE_BYTES

    def build(source: Mapping[str, object]) -> dict[str, object]:
        facts, _ = _envelope_facts(harness, "PreToolUse", source, workspace=workspace, home_dir=home_dir)
        return {**facts, **review}

    review_input = build(payload)
    if connector_candidate:
        with_env = {**review_input, "connector_env": dict(os.environ)}
        if _request_bytes({"query": with_env}) <= limit:
            return with_env
    if _request_bytes({"query": review_input}) <= limit:
        return review_input
    shrunk = _without_pass_through_blobs(payload)
    if shrunk is None:
        raise NativeHookAdapterError(_REQUEST_TOO_LARGE)
    review_input = build(shrunk)
    if _request_bytes({"query": review_input}) > limit:
        raise NativeHookAdapterError(_REQUEST_TOO_LARGE)
    return review_input


__all__ = ["native_review_input"]
