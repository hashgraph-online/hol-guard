"""Native selection and refusal checks for bounded packaged binary recognition."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.checks import security_binaries as binaries
from codex_plugin_scanner.guard.mdm import runtime_request

_SCHEMA = "guard.scanner-packaged-binary.v1"


def _response(request, binary):
    wire = request()
    return {
        "schema": _SCHEMA,
        "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
        "binary": binary,
    }


def _recognized():
    return {"format": "mach-o", "architectures": 1, "code_signature_present": True}


def test_selected_native_result_is_bound_and_never_reads_content_in_python(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "synthetic-tool"
    path.write_bytes(b"synthetic bytes must stay local")
    legacy = Mock(side_effect=AssertionError("selected route cannot replay legacy parser"))
    monkeypatch.setattr(binaries, "_inspect_packaged_binary_legacy", legacy)

    def answer(feature, command, request, **kwargs):
        assert feature == "native-scanner-packaged-binary-v1"
        assert command == "scanner-packaged-binary"
        assert kwargs["bounded_input"] and kwargs["reject_duplicate_reply_keys"]
        wire = request()
        assert json.loads(wire) == {"schema": _SCHEMA, "path": str(path.absolute())}
        assert "synthetic bytes" not in wire
        return _response(lambda: wire, _recognized())

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    assert binaries.inspect_packaged_binary(path) == binaries.PackagedBinary("mach-o", 1, True)
    legacy.assert_not_called()


@pytest.mark.parametrize("case", ["missing", "digest", "schema", "flag", "count", "format", "extra", "unrecognized"])
def test_selected_native_failure_does_not_replay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    legacy = Mock(side_effect=AssertionError("selected route cannot replay legacy parser"))
    monkeypatch.setattr(binaries, "_inspect_packaged_binary_legacy", legacy)

    def answer(_feature, _command, request, **kwargs):
        reply = _response(request, _recognized())
        if case == "missing":
            return None
        if case == "digest":
            reply["request_sha256"] = "0" * 64
        elif case == "schema":
            reply["schema"] = "wrong"
        elif case == "flag":
            reply["binary"]["code_signature_present"] = 1
        elif case == "count":
            reply["binary"]["architectures"] = 2
        elif case == "format":
            reply["binary"]["format"] = "unknown"
        elif case == "extra":
            reply["binary"]["unverified"] = False
        else:
            reply["binary"] = None
        return reply

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    assert binaries.inspect_packaged_binary(tmp_path / "synthetic-tool") is None
    legacy.assert_not_called()


def test_prior_runtime_retains_legacy_parser(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "synthetic-tool"
    expected = binaries.PackagedBinary("mach-o", 1, False)
    legacy = Mock(return_value=expected)
    monkeypatch.setattr(binaries, "_inspect_packaged_binary_legacy", legacy)
    monkeypatch.setattr(runtime_request, "runtime_answer", Mock(return_value=None))
    assert binaries.inspect_packaged_binary(path) == expected
    legacy.assert_called_once_with(path)
