"""Test-only wire receipts for filesystem errors enforced by native unit tests.

For hosts where chmod cannot create a real permission error, inject only the
already-projected native response at the transport boundary. The public adapter,
page validation, model hydration, and caller assertions still execute.
"""

from __future__ import annotations

import base64
import hashlib
import json

import pytest


def candidate_row(eco: str, kind: str, root: str, manifest: str, reason: str = "") -> dict[str, object]:
    return {
        "ecosystem": eco,
        "kind": kind,
        "root": root,
        "manifest": manifest,
        "reason": reason,
        "entry": None,
        "entry_index": None,
        "marketplace_manifest": None,
        "source_entry": None,
        "config_layers": [],
    }


def permission_receipt(monkeypatch: pytest.MonkeyPatch, operation: str, result: object) -> None:
    from codex_plugin_scanner.guard.mdm import runtime_request

    raw = json.dumps(result, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    calls = []

    def answer(feature: str, command: str, frame: str, **_kwargs: object) -> dict[str, object]:
        assert feature == "native-scanner-ecosystem-v1"
        assert command == "scanner-ecosystem"
        request = json.loads(frame)
        assert request["schema"] == "guard.scanner-ecosystem.v1"
        assert json.loads(request["body"])["op"] == operation
        assert request["offset"] == 0 and not calls
        calls.append(operation)
        return {
            "schema": request["schema"],
            "result": "page",
            "start": 0,
            "next": len(raw),
            "total": len(raw),
            "request_sha256": hashlib.sha256(frame.encode("ascii")).hexdigest(),
            "result_sha256": hashlib.sha256(raw).hexdigest(),
            "data": base64.b64encode(raw).decode("ascii"),
        }

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
