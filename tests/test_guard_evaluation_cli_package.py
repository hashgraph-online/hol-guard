from __future__ import annotations

import hashlib
import io
import json
import os
import zipfile
from pathlib import Path
from typing import cast

import pytest
from codex_plugin_scanner.guard.evaluation_cli import main
from codex_plugin_scanner.guard.evaluation_contracts import EvaluationContractError

from codex_plugin_scanner.guard.evaluation_evidence_package import (
    EvaluationEvidencePackageError,
    build_evaluation_evidence_package,
    verify_evaluation_evidence_package,
)

from .evaluation_cli_fixtures import _payload, _result, _write_profile


@pytest.mark.parametrize("max_output_bytes", [1048576, 1048576.0])
def test_native_package_preserves_legacy_archive_bytes(tmp_path: Path, max_output_bytes: int | float) -> None:
    _, _, profile = _write_profile(tmp_path)
    limits = cast(dict[str, object], profile["resourceLimits"])
    limits["maxOutputBytes"] = max_output_bytes
    result = _result(profile)

    def legacy_json(value: dict[str, object]) -> bytes:
        return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()

    records = {"profile.json": legacy_json(profile), "result.json": legacy_json(result)}
    manifest = {
        "schemaVersion": "guard.evaluation-evidence-package.v1",
        "profileId": profile["profileId"],
        "resultId": result["resultId"],
        "proofBoundary": "caller_supplied_unverified",
        "files": [
            {
                "path": name,
                "sha256": hashlib.sha256(data).hexdigest(),
                "sizeBytes": len(data),
            }
            for name, data in records.items()
        ],
    }
    records["manifest.json"] = legacy_json(manifest)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        for name, data in records.items():
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o600 << 16
            archive.writestr(entry, data)

    packaged = build_evaluation_evidence_package(profile, result)
    assert packaged == output.getvalue()
    assert verify_evaluation_evidence_package(packaged) == manifest


@pytest.mark.parametrize(
    "case",
    [
        "force-old",
        "new-cli-old-resident",
        "new-native",
        "failed-probe",
        "invalid-probe",
        "unbound-reply",
        "invalid-layout",
        "size-mismatch",
    ],
)
def test_evidence_archive_only_falls_back_before_native_selection(tmp_path, monkeypatch, case):
    from codex_plugin_scanner.guard.native_runner_authority import NativeRunnerAuthorityError

    from codex_plugin_scanner.guard import evaluation_evidence_package as module

    _, _, profile = _write_profile(tmp_path)
    result = _result(profile)
    if case == "force-old":
        monkeypatch.setenv("HOL_GUARD_NATIVE", "force")

    calls = []
    legacy_calls = []
    original_archive = module._compatibility_archive
    profile_bytes, result_bytes = module._json_bytes(profile), module._json_bytes(result)
    manifest_bytes = module._json_bytes(module._manifest(profile, result, profile_bytes, result_bytes))
    expected = original_archive(profile_bytes, result_bytes, manifest_bytes)

    def compatibility(*args):
        legacy_calls.append(True)
        return original_archive(*args)

    def answer(kind, args, *, timeout_seconds=None):
        calls.append(kind)
        if kind == "evaluation_contract":
            assert args["op"] == "profile"
            assert args["portable"] is False
            assert timeout_seconds == 30.0
            assert args["probe"] == "evaluation-evidence-archive-v1"
            if case in {"force-old", "new-cli-old-resident"}:
                return {"ok": True}
            if case == "failed-probe":
                raise NativeRunnerAuthorityError("synthetic transport refusal")
            if case == "invalid-probe":
                return {"ok": 1}
            return {"ok": True, "feature": args["probe"]}
        assert kind == "evaluation_evidence_archive_layout"
        if case == "new-native":
            with zipfile.ZipFile(io.BytesIO(expected)) as archive:
                first, second, manifest = [entry.header_offset for entry in archive.infolist()]
            return {
                "schema": "guard.evaluation-evidence-package.v1",
                "profile": expected[first : second - len(profile_bytes)].hex(),
                "result": expected[second : manifest - len(result_bytes)].hex(),
                "suffix": expected[manifest:].hex(),
                "size": len(expected),
            }
        if case == "unbound-reply":
            raise NativeRunnerAuthorityError("synthetic request digest mismatch")
        return {
            "schema": "guard.evaluation-evidence-package.v1",
            "profile": "invalid" if case == "invalid-layout" else "504b0304",
            "result": "504b0304",
            "suffix": "504b0304",
            "size": 1,
        }

    monkeypatch.setattr(module, "_compatibility_archive", compatibility)
    monkeypatch.setattr("codex_plugin_scanner.guard.native_runner_authority.native_runner_authority", answer)
    if case in {"force-old", "new-cli-old-resident"}:
        assert module._package_bytes(profile, result, portable=False).startswith(b"PK\x03\x04")
        assert calls == ["evaluation_contract"]
        assert legacy_calls == [True]
    elif case == "new-native":
        assert module._package_bytes(profile, result, portable=False) == expected
        assert calls == ["evaluation_contract", "evaluation_evidence_archive_layout"]
        assert not legacy_calls
    else:
        with pytest.raises(EvaluationEvidencePackageError, match="unavailable"):
            module._package_bytes(profile, result, portable=False)
        assert not legacy_calls
        if case in {"failed-probe", "invalid-probe"}:
            assert calls == ["evaluation_contract"]
        else:
            assert calls == ["evaluation_contract", "evaluation_evidence_archive_layout"]


def test_portable_evidence_probe_keeps_default_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.evaluation_evidence_package import _serving_resident_can_layout

    def answer(kind, args, *, timeout_seconds):
        assert kind == "evaluation_contract"
        assert args["portable"] is True
        assert timeout_seconds is None
        return {"ok": True, "feature": args["probe"]}

    monkeypatch.setattr("codex_plugin_scanner.guard.native_runner_authority.native_runner_authority", answer)
    assert _serving_resident_can_layout({}, portable=True)


def test_verify_evidence_reports_canonical_manifest(tmp_path: Path, capsys) -> None:
    profile_path, _, profile = _write_profile(tmp_path)
    result = _result(profile)
    package_path = tmp_path / "evidence.zip"
    package_path.write_bytes(build_evaluation_evidence_package(profile, result))

    status = main(["verify-evidence", str(package_path)])

    payload = _payload(capsys)
    assert status == 0
    assert payload["status"] == "passed"
    assert payload["manifest"]["proofBoundary"] == "caller_supplied_unverified"  # type: ignore[index]
    assert payload["manifest"]["profileId"] == profile["profileId"]  # type: ignore[index]
    assert profile_path.is_file()


@pytest.mark.parametrize("entry_name", ["profile.json", "result.json", "manifest.json"])
def test_verify_evidence_rejects_duplicate_json_keys_early(tmp_path: Path, entry_name: str) -> None:
    _, _, profile = _write_profile(tmp_path)
    packaged = build_evaluation_evidence_package(profile, _result(profile))
    with zipfile.ZipFile(io.BytesIO(packaged)) as original:
        entries = {name: original.read(name) for name in original.namelist()}
    entries[entry_name] = entries[entry_name].replace(b"{", b'{"duplicate":0,"duplicate":1,', 1)

    output = io.BytesIO()
    with zipfile.ZipFile(output, mode="w", compression=zipfile.ZIP_STORED) as archive:
        for name in ("profile.json", "result.json", "manifest.json"):
            archive.writestr(name, entries[name])

    with pytest.raises(EvaluationContractError, match="could not be read"):
        verify_evaluation_evidence_package(output.getvalue())


@pytest.mark.skipif(os.name == "nt", reason="evidence package writer requires POSIX directory descriptors")
def test_package_evidence_writes_a_private_package_that_verify_can_read(tmp_path: Path, capsys) -> None:
    profile_path, _, profile = _write_profile(tmp_path)
    result_path = tmp_path / "result.json"
    result_path.write_text(json.dumps(_result(profile)), encoding="utf-8")

    status = main(
        [
            "package-evidence",
            "--profile",
            str(profile_path),
            "--result",
            str(result_path),
            "--output-dir",
            str(tmp_path),
        ]
    )

    payload = _payload(capsys)
    assert status == 0
    assert payload["command"] == "package-evidence"
    assert payload["status"] == "passed"
    package = payload["package"]
    package_path = Path(package["path"])  # type: ignore[index]
    assert package_path.parent == tmp_path
    assert package["digest"].startswith("sha256:")  # type: ignore[index]
    assert package["proofBoundary"] == "caller_supplied_unverified"  # type: ignore[index]
    assert package_path.is_file()

    verify_status = main(["verify-evidence", str(package_path)])
    verify_payload = _payload(capsys)
    assert verify_status == 0
    assert verify_payload["status"] == "passed"
    assert verify_payload["manifest"]["proofBoundary"] == "caller_supplied_unverified"  # type: ignore[index]


def test_package_evidence_rejects_mismatched_result_without_echoing_values(tmp_path: Path, capsys) -> None:
    profile_path, _, profile = _write_profile(tmp_path)
    secret_marker = "private-result-marker"
    result_path = tmp_path / "result.json"
    result_path.write_text(json.dumps(_result(profile, profile_id=secret_marker)), encoding="utf-8")

    status = main(
        [
            "package-evidence",
            "--profile",
            str(profile_path),
            "--result",
            str(result_path),
            "--output-dir",
            str(tmp_path),
        ]
    )

    payload = _payload(capsys)
    assert status == 2
    assert payload["status"] == "not_run"
    assert payload["error"] == {"code": "result_invalid", "message": "evaluation result is invalid"}
    assert secret_marker not in json.dumps(payload)
    assert not list(tmp_path.glob("hol-guard-eval-evidence-*.zip"))


def test_package_evidence_bounds_result_json_before_parsing(tmp_path: Path, capsys) -> None:
    profile_path, _, _ = _write_profile(tmp_path)
    secret_marker = b"private-oversized-result-marker"
    result_path = tmp_path / "result.json"
    result_path.write_bytes(b'{"marker":"' + secret_marker + b'","padding":"' + b"x" * (1024 * 1024) + b'"}')

    status = main(
        [
            "package-evidence",
            "--profile",
            str(profile_path),
            "--result",
            str(result_path),
            "--output-dir",
            str(tmp_path),
        ]
    )

    payload = _payload(capsys)
    assert status == 2
    assert payload["status"] == "blocked_environment"
    assert payload["error"] == {
        "code": "result_too_large",
        "message": "evaluation result exceeds the configured input limit",
    }
    assert secret_marker.decode() not in json.dumps(payload)
    assert not list(tmp_path.glob("hol-guard-eval-evidence-*.zip"))


@pytest.mark.parametrize(
    ("record", "raw", "expected_code"),
    [
        ("profile", '{"profileId":"one","profileId":"two"}', "profile_json_invalid"),
        ("profile", '{"profileId":NaN}', "profile_json_invalid"),
        ("result", '{"resultId":"one","resultId":"two"}', "result_json_invalid"),
        ("result", '{"resultId":Infinity}', "result_json_invalid"),
    ],
)
def test_package_evidence_rejects_ambiguous_json_records(
    tmp_path: Path, capsys, record: str, raw: str, expected_code: str
) -> None:
    profile_path, _, profile = _write_profile(tmp_path)
    result_path = tmp_path / "result.json"
    if record == "profile":
        profile_path.write_text(raw, encoding="utf-8")
        result_path.write_text(json.dumps(_result(profile)), encoding="utf-8")
    else:
        result_path.write_text(raw, encoding="utf-8")

    status = main(
        [
            "package-evidence",
            "--profile",
            str(profile_path),
            "--result",
            str(result_path),
            "--output-dir",
            str(tmp_path),
        ]
    )

    payload = _payload(capsys)
    assert status == 2
    assert payload["error"]["code"] == expected_code  # type: ignore[index]
    assert not list(tmp_path.glob("hol-guard-eval-evidence-*.zip"))


@pytest.mark.skipif(os.name == "nt", reason="evidence package writer requires POSIX directory descriptors")
def test_package_evidence_rejects_overwrite_and_out_of_scope_output(tmp_path: Path, capsys) -> None:
    profile_path, _, profile = _write_profile(tmp_path)
    result_path = tmp_path / "result.json"
    result_path.write_text(json.dumps(_result(profile)), encoding="utf-8")
    arguments = [
        "package-evidence",
        "--profile",
        str(profile_path),
        "--result",
        str(result_path),
        "--output-dir",
        str(tmp_path),
    ]

    assert main(arguments) == 0
    first_payload = _payload(capsys)
    package_path = Path(first_payload["package"]["path"])  # type: ignore[index]

    assert main(arguments) == 2
    overwrite_payload = _payload(capsys)
    assert overwrite_payload["status"] == "blocked_environment"
    assert overwrite_payload["error"] == {
        "code": "output_exists",
        "message": "evaluation evidence package already exists",
    }
    assert package_path.is_file()

    outside = tmp_path / "different-private-root"
    outside.mkdir(mode=0o700)
    outside_arguments = [*arguments[:-1], str(outside)]
    assert main(outside_arguments) == 2
    scope_payload = _payload(capsys)
    assert scope_payload["status"] == "blocked_environment"
    assert scope_payload["error"] == {
        "code": "output_scope_invalid",
        "message": "evaluation evidence output is outside the profile private temporary scope",
    }
    assert list(outside.iterdir()) == []


@pytest.mark.skipif(os.name == "nt", reason="evidence package writer requires POSIX directory descriptors")
def test_package_evidence_reports_generic_write_failure_without_calling_it_an_overwrite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    profile_path, _, profile = _write_profile(tmp_path)
    result_path = tmp_path / "result.json"
    result_path.write_text(json.dumps(_result(profile)), encoding="utf-8")

    def fail_sync(_descriptor: int) -> None:
        raise OSError("synthetic permission failure")

    monkeypatch.setattr("codex_plugin_scanner.guard.evaluation_evidence_package.os.fsync", fail_sync)
    status = main(
        [
            "package-evidence",
            "--profile",
            str(profile_path),
            "--result",
            str(result_path),
            "--output-dir",
            str(tmp_path),
        ]
    )

    payload = _payload(capsys)
    assert status == 2
    assert payload["status"] == "blocked_environment"
    assert payload["error"] == {
        "code": "evidence_package_write_failed",
        "message": "evaluation evidence package could not be written safely",
    }
    assert not list(tmp_path.glob("hol-guard-eval-evidence-*.zip"))


def test_package_evidence_uses_typed_failure_code_when_message_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    profile_path, _, profile = _write_profile(tmp_path)
    result_path = tmp_path / "result.json"
    result_path.write_text(json.dumps(_result(profile)), encoding="utf-8")

    def fail_write(*_args: object, **_kwargs: object) -> None:
        raise EvaluationEvidencePackageError("output_exists", "changed diagnostic text")

    monkeypatch.setattr("codex_plugin_scanner.guard.evaluation_cli.write_evaluation_evidence_package", fail_write)
    status = main(["package-evidence", str(profile_path), str(result_path), str(tmp_path)])

    payload = _payload(capsys)
    assert status == 2
    assert payload["error"] == {
        "code": "output_exists",
        "message": "evaluation evidence package already exists",
    }
    assert "changed diagnostic text" not in json.dumps(payload)


@pytest.mark.skipif(os.name == "nt", reason="fixture exercises POSIX host path normalization")
def test_build_evidence_accepts_host_normalized_root(tmp_path: Path) -> None:
    _, _, profile = _write_profile(tmp_path)
    (tmp_path / "nested").mkdir(mode=0o700)
    scope = cast(dict[str, object], profile["targetScope"])
    declared_root = str(tmp_path / "nested" / "..")
    scope["rootPath"] = declared_root
    scope["allowedPaths"] = [str(tmp_path / "workspace")]

    data = build_evaluation_evidence_package(profile, _result(profile))

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        stored = json.loads(archive.read("profile.json"))
    assert stored["targetScope"]["rootPath"] == declared_root


@pytest.mark.skipif(os.name == "nt", reason="evidence package writer requires POSIX directory descriptors")
def test_package_evidence_rejects_nonportable_root_before_writing(tmp_path: Path, capsys) -> None:
    profile_path, _, profile = _write_profile(tmp_path)
    (tmp_path / "nested").mkdir(mode=0o700)
    declared_root = str(tmp_path / "nested" / "..")
    profile["targetScope"]["rootPath"] = declared_root  # type: ignore[index]
    profile["targetScope"]["allowedPaths"] = [str(tmp_path / "workspace")]  # type: ignore[index]
    profile_path.write_text(json.dumps(profile), encoding="utf-8")
    result_path = tmp_path / "result.json"
    result_path.write_text(json.dumps(_result(profile)), encoding="utf-8")

    status = main(["package-evidence", str(profile_path), str(result_path), str(tmp_path)])

    payload = _payload(capsys)
    assert status == 2
    assert payload["status"] == "failed"
    assert payload["error"] == {
        "code": "evidence_package_invalid",
        "message": "evaluation evidence package is invalid",
    }
    assert not list(tmp_path.glob("hol-guard-eval-evidence-*.zip"))


@pytest.mark.skipif(os.name == "nt", reason="evidence package writer requires POSIX directory descriptors")
def test_package_evidence_reports_unpaired_surrogate_without_traceback(tmp_path: Path, capsys) -> None:
    profile_path, _, profile = _write_profile(tmp_path)
    profile["hostIdentity"]["product"] = "\ud800"  # type: ignore[index]
    profile_path.write_text(json.dumps(profile), encoding="utf-8")
    result_path = tmp_path / "result.json"
    result_path.write_text(json.dumps(_result(profile)), encoding="utf-8")

    status = main(["package-evidence", str(profile_path), str(result_path), str(tmp_path)])

    payload = _payload(capsys)
    assert status == 2
    # The profile check rejects the text before any package is written.
    assert payload["error"]["code"] == "profile_invalid"  # type: ignore[index]
    assert "\ud800" not in json.dumps(payload)
    assert not list(tmp_path.glob("hol-guard-eval-evidence-*.zip"))
