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
    _host_facts,
    _optional_text,
    _request_bytes,
    _tagged,
    _Tagger,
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
        tagger = _Tagger()
        return {
            "harness": harness,
            "event_name": "PreToolUse",
            "payload": _tagged(tagger, source),
            "workspace": _optional_text(workspace),
            "home_dir": _optional_text(home_dir),
            "devin_project_dir": os.environ.get("DEVIN_PROJECT_DIR") or None,
            "path_env": os.environ.get("PATH") or None,
            "host": _host_facts(),
            **review,
        }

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
