"""Bounded target facts for the resident and the earlier one-shot probe."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path

_FEATURE = "native-codex-app-server-target-v1"
_COMMAND = "codex-app-server-target"
_OUTPUT_LIMIT = 4096
_TIMEOUT_SECONDS = 5.0
_THREAD_KEYS = (
    "codex_thread_id",
    "thread_id",
    "threadId",
    "conversation_id",
    "conversationId",
    "session_id",
    "sessionId",
)
_LOCATION_KEYS = (
    "codex_app_server_socket",
    "app_server_socket",
    "appServerSocket",
    "codex_home",
    "codexHome",
)


def _roots() -> dict[str, str]:
    return {"home_dir": str(Path.home()), "temp_dir": tempfile.gettempdir(), "cwd": os.getcwd()}


def offer_session_json(metadata: Mapping[str, object]) -> str:
    # Older residents read just the flat aliases. Never copy the operation or
    # other metadata into the request, even when a target cannot be encoded.
    session = {key: value for key in _THREAD_KEYS if isinstance(value := metadata.get(key), str)}
    if session:
        try:
            # Native selection skips non-text aliases. Keep the earlier encoding
            # refusal for invalid values without sending nested metadata.
            for key in (*_THREAD_KEYS, *_LOCATION_KEYS):
                raw = metadata.get(key)
                if raw is not None and not isinstance(raw, str):
                    json.dumps(raw, allow_nan=False)
            locations = {key: value for key in _LOCATION_KEYS if isinstance(value := metadata.get(key), str)}
            encoded = json.dumps({**session, "probe": {**_roots(), "metadata": locations}}, allow_nan=False)
            if len(encoded) <= 1024 * 1024:
                return encoded
        except (OSError, RuntimeError, TypeError, ValueError):
            pass
    return json.dumps({**session, "probe": None})


def codex_app_server_target_reachable(metadata: Mapping[str, object]) -> bool:
    """Prove a recorded Codex target is safe and accepting local connections.

    False when the native runtime cannot be asked: nothing is proven then.
    """

    from .mdm.runtime_request import runtime_answer

    try:
        fields = {key: metadata[key] for key in (*_THREAD_KEYS, *_LOCATION_KEYS) if key in metadata}
        encoded = json.dumps({**_roots(), "metadata": fields}, sort_keys=True, allow_nan=False)
    except (OSError, RuntimeError, TypeError, ValueError):
        return False
    answer = runtime_answer(_FEATURE, _COMMAND, encoded, output_limit=_OUTPUT_LIMIT, timeout_seconds=_TIMEOUT_SECONDS)
    return answer is not None and answer.get("reachable") is True
