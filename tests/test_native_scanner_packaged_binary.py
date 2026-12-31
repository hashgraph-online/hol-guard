"""Native selection and refusal checks for bounded packaged binary recognition."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.checks import security_binaries as binaries
from codex_plugin_scanner.guard import native_runtime, native_runtime_absence
from codex_plugin_scanner.guard.mdm import runtime_request

_SCHEMA = "guard.scanner-packaged-binary.v1"


@pytest.fixture(autouse=True)
def _selected_runtime(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        Mock(
            return_value=SimpleNamespace(
                available=True,
                compatible=True,
                identity=object(),
                capabilities=SimpleNamespace(features=("native-scanner-packaged-binary-v1",)),
                mode="auto",
            )
        ),
    )


def _wire_path(path: Path) -> dict[str, str]:
    text = str(path.absolute())
    encoded = text.encode("utf-16-le", "surrogatepass") if os.name == "nt" else os.fsencode(text)
    return {"schema": _SCHEMA, "path_encoding": "utf16le" if os.name == "nt" else "os_bytes", "path_hex": encoded.hex()}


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
        assert json.loads(wire) == _wire_path(path)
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
    monkeypatch.setattr(binaries, "_native_binary_recognition_available", Mock(return_value=False))
    monkeypatch.setattr(runtime_request, "runtime_answer", Mock(side_effect=AssertionError("prior runtime")))
    assert binaries.inspect_packaged_binary(path) == expected
    legacy.assert_called_once_with(path)


def test_probe_miss_and_positive_selection_cannot_replay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "fixture"
    legacy = Mock(side_effect=AssertionError("native probe failure cannot replay"))
    monkeypatch.setattr(binaries, "_inspect_packaged_binary_legacy", legacy)
    runtime = Mock(return_value=None)
    monkeypatch.setattr(runtime_request, "runtime_answer", runtime)
    assert binaries.inspect_packaged_binary(path) is None
    runtime.assert_called_once()
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        Mock(
            return_value=SimpleNamespace(
                available=False, compatible=False, identity=None, capabilities=None, mode="auto"
            )
        ),
    )
    monkeypatch.setattr(native_runtime_absence, "native_runtime_hostless", Mock(return_value=False))
    runtime.reset_mock()
    assert binaries.inspect_packaged_binary(path) is None
    runtime.assert_not_called()
    legacy.assert_not_called()


def test_lossless_long_path_can_reach_native_without_legacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / ("fixture-" + "x" * 4100 + chr(0xDCFF))
    legacy = Mock(side_effect=AssertionError("path encoding must not choose legacy"))
    monkeypatch.setattr(binaries, "_inspect_packaged_binary_legacy", legacy)

    def answer(_feature, _command, request, **kwargs):
        wire = request()
        assert json.loads(wire) == _wire_path(path)
        return _response(lambda: wire, _recognized())

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    assert binaries.inspect_packaged_binary(path) == binaries.PackagedBinary("mach-o", 1, True)
    legacy.assert_not_called()


def test_rejected_installed_runtime_is_not_hostless(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    candidate = tmp_path / "_native" / "fixture"
    candidate.parent.mkdir()
    candidate.write_bytes(b"invalid installed runtime")
    monkeypatch.setattr(native_runtime, "native_mode", lambda: "auto")
    monkeypatch.setattr(native_runtime, "_bundled_runtime_candidate", lambda: candidate)
    monkeypatch.setattr(native_runtime, "_runtime_candidates", lambda: (candidate,))
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        Mock(
            return_value=SimpleNamespace(
                available=False, compatible=False, mode="auto", identity=None, capabilities=None
            )
        ),
    )
    assert binaries._native_binary_recognition_available() is None
    candidate.unlink()
    assert binaries._native_binary_recognition_available() is False
