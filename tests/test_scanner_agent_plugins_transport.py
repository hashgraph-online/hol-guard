"""Exercise the scanner's selected Plugin Kit JSON reply boundary."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.checks import agent_plugins
from codex_plugin_scanner.guard import codex_hook_launch_runtime, native_runtime
from codex_plugin_scanner.guard.plugin_kit import cli

_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"


@pytest.mark.parametrize(
    "kind",
    [
        "valid",
        "valid_failed",
        "state",
        "request_sha256",
        "metadata",
        "envelope",
        "nested",
        "wrong_digest",
        "wrong_index",
        "failed_without_error",
    ],
)
def test_selected_reply_rejects_ambiguous_or_unbound_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=tmp_path / "runtime"),
        capabilities=SimpleNamespace(features={cli.PLUGIN_KIT_FEATURE, cli.SCANNER_PROJECTION_FEATURE}),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda: status)
    calls: list[str] = []

    def reply(_command: tuple[str, ...], *, input_text: str, **_kwargs: object) -> SimpleNamespace:
        calls.append(input_text)
        digest = hashlib.sha256(input_text.encode("ascii")).hexdigest()
        encoded = json.dumps(
            {
                "ok": True,
                "result": {
                    "schema": "guard.agent-plugins-scanner.v1",
                    "package_index": 7,
                    "spec": cli.AGENT_PLUGINS_SPEC,
                    "state": "passed",
                    "diagnostics": [],
                    "metadata": {"spec": cli.AGENT_PLUGINS_SPEC, "conformant": "true"},
                    "request_sha256": digest,
                },
            }
        )
        if kind == "state":
            encoded = encoded.replace('"state": "passed"', '"state": "failed", "state": "passed"')
        elif kind == "request_sha256":
            encoded = encoded.replace('"request_sha256":', '"request_sha256": "wrong", "request_sha256":')
        elif kind == "metadata":
            encoded = encoded.replace('"conformant": "true"', '"conformant": "false", "conformant": "true"')
        elif kind == "envelope":
            encoded = encoded.replace('"ok": true', '"ok": false, "ok": true')
        elif kind == "nested":
            encoded = "[" * 2000 + "0" + "]" * 2000
        elif kind in {"wrong_digest", "wrong_index", "failed_without_error", "valid_failed"}:
            document = json.loads(encoded)
            result = document["result"]
            if kind == "wrong_digest":
                assert digest != "0" * 64
                result["request_sha256"] = "0" * 64
            elif kind == "wrong_index":
                result["package_index"] = 8
            else:
                result["state"] = "failed"
                result["metadata"]["conformant"] = "false"
                if kind == "valid_failed":
                    result["diagnostics"] = [
                        {"code": "synthetic_format_error", "level": "error", "section": None, "location": "plugin.json"}
                    ]
            encoded = json.dumps(document)
        return SimpleNamespace(
            stdout=encoded,
            returncode=0,
            timed_out=False,
            output_limit_exceeded=False,
            containment_failed=False,
        )

    monkeypatch.setattr(codex_hook_launch_runtime, "run_isolated_hook_process", reply)
    check, integration = agent_plugins.check_agent_plugins(tmp_path, 7, _SCHEMA)
    assert len(calls) == 1
    assert json.loads(calls[0])["scanner_package_index"] == 7
    assert check.passed == (kind == "valid")
    completed = kind in {"valid", "valid_failed"}
    assert check.completed == completed
    assert integration.status == ("completed" if completed else "unavailable")
    assert integration.findings_count == (1 if kind == "valid_failed" else 0)
