"""Reproduce the encrypted result envelope used by the OMP extension."""

import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def encrypted_result(payload: dict[str, object], directory: str) -> dict[str, object]:
    assert payload["hook_event_name"] == "PostToolUse"
    text = payload["tool_response"]
    assert isinstance(text, str) and text
    # Grow the synthetic response past the extension's inline limit.
    response = [{"type": "text", "text": text * (24000 // len(text) + 1)}]
    data = json.dumps(dict(payload, tool_response=response), ensure_ascii=True).encode()
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    sealed = AESGCM(key).encrypt(nonce, data, None)
    path = Path(directory) / "payload.json"
    path.write_bytes(sealed)
    path.chmod(0o600)
    return {
        "hook_event_name": payload["hook_event_name"],
        "tool_name": payload["tool_name"],
        "guard_execution_environment": payload["guard_execution_environment"],
        "guard_payload_ref": {
            "version": 1,
            "path": str(path),
            "sha256": hashlib.sha256(sealed).hexdigest(),
            "encoding": "json",
            "encryption": "aes-256-gcm",
            "key": _encode(key),
            "nonce": _encode(nonce),
            "serialized_chars": len(data),
        },
    }
