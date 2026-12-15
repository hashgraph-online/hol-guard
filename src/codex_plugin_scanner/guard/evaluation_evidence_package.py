"""Deterministic, local packaging of validated evaluation records.

An archive preserves caller-supplied profile and result records. Its hashes
detect accidental corruption when a separately trusted archive digest is
available; they do not authenticate a host action or upgrade proof level.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import stat
import zipfile
import zlib
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from .evaluation_contracts import (
    _HOST_CHECK_TIMEOUT_SECONDS,
    EvaluationContractError,
    EvaluationProfile,
    EvaluationResult,
    validate_evaluation_profile,
    validate_evaluation_result,
)
from .evaluation_json import reject_duplicate_keys
from .evaluation_preflight import _safe_temp_parent

EVALUATION_EVIDENCE_PACKAGE_SCHEMA_VERSION = "guard.evaluation-evidence-package.v1"
EVALUATION_PROOF_BOUNDARY = "caller_supplied_unverified"
_PROFILE_NAME = "profile.json"
_RESULT_NAME = "result.json"
_MANIFEST_NAME = "manifest.json"
_ARCHIVE_NAMES = (_PROFILE_NAME, _RESULT_NAME, _MANIFEST_NAME)
MAX_EVIDENCE_PACKAGE_BYTES = 64 * 1024 * 1024


class EvaluationEvidencePackageError(EvaluationContractError):
    """A package failure with a stable machine code and value-free message."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class EvaluationEvidencePackage:
    """One newly written local archive, with its separately pinnable digest."""

    path: Path
    digest: str
    size_bytes: int


def _json_bytes(value: Mapping[str, object]) -> bytes:
    try:
        return (
            json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
        ).encode("utf-8")
    except UnicodeError as exc:
        raise EvaluationEvidencePackageError(
            "invalid_text", "evaluation evidence package contains invalid text"
        ) from exc


def _record_payloads(
    profile: EvaluationProfile | Mapping[str, object],
    result: EvaluationResult | Mapping[str, object],
    *,
    portable: bool = False,
) -> tuple[dict[str, object], dict[str, object]]:
    profile_payload = profile.to_dict() if isinstance(profile, EvaluationProfile) else copy.deepcopy(dict(profile))
    result_payload = result.to_dict() if isinstance(result, EvaluationResult) else copy.deepcopy(dict(result))
    validate_evaluation_profile(profile_payload, portable=portable)
    validate_evaluation_result(result_payload, profile_payload, portable=portable)
    return profile_payload, result_payload


def _manifest(
    profile: Mapping[str, object], result: Mapping[str, object], profile_bytes: bytes, result_bytes: bytes
) -> dict[str, object]:
    return {
        "schemaVersion": EVALUATION_EVIDENCE_PACKAGE_SCHEMA_VERSION,
        "profileId": profile["profileId"],
        "resultId": result["resultId"],
        "proofBoundary": EVALUATION_PROOF_BOUNDARY,
        "files": [
            {
                "path": _PROFILE_NAME,
                "sha256": hashlib.sha256(profile_bytes).hexdigest(),
                "sizeBytes": len(profile_bytes),
            },
            {"path": _RESULT_NAME, "sha256": hashlib.sha256(result_bytes).hexdigest(), "sizeBytes": len(result_bytes)},
        ],
    }


def _package_bytes(
    profile_payload: Mapping[str, object], result_payload: Mapping[str, object], *, portable: bool
) -> bytes:
    profile_bytes = _json_bytes(profile_payload)
    result_bytes = _json_bytes(result_payload)
    limits = cast(Mapping[str, object], profile_payload["resourceLimits"])
    # JSON Schema accepts integral floats; only the Rust wire needs an int.
    limit = min(int(cast(int | float, limits["maxOutputBytes"])), MAX_EVIDENCE_PACKAGE_BYTES)
    if len(profile_bytes) + len(result_bytes) > limit:
        raise EvaluationEvidencePackageError(
            "output_limit", "evaluation evidence package exceeds the declared output limit"
        )
    if not _serving_resident_can_layout(profile_payload, portable=portable):
        # A successful bound probe proved the serving resident is older.
        # Never fall back after a failed probe or selected archive request.
        packaged = _compatibility_archive(
            profile_bytes,
            result_bytes,
            _json_bytes(_manifest(profile_payload, result_payload, profile_bytes, result_bytes)),
        )
        if len(packaged) > limit:
            raise EvaluationEvidencePackageError(
                "output_limit", "evaluation evidence package exceeds the declared output limit"
            )
        return packaged
    return _native_archive(profile_payload, result_payload, profile_bytes, result_bytes, limit=limit)


_LAYOUT_FEATURE = "evaluation-evidence-archive-v1"


def _serving_resident_can_layout(profile: Mapping[str, object], *, portable: bool) -> bool:
    """Ask the actual authenticated resident, not the local launch binary."""
    from tempfile import gettempdir

    from .native_process_stop_scope import native_process_stop_requested
    from .native_runner_authority import NativeRunnerAuthorityError, native_runner_authority

    if native_process_stop_requested():
        raise _native_unavailable()
    try:
        answer = native_runner_authority(
            "evaluation_contract",
            {
                "op": "profile",
                "profile": profile,
                "portable": portable,
                "temp_root": gettempdir(),
                "probe": _LAYOUT_FEATURE,
            },
            timeout_seconds=None if portable else _HOST_CHECK_TIMEOUT_SECONDS,
        )
    except NativeRunnerAuthorityError as error:
        raise _native_unavailable() from error
    if native_process_stop_requested():
        raise _native_unavailable()
    if answer == {"ok": True, "feature": _LAYOUT_FEATURE} and answer["ok"] is True:
        return True
    if answer == {"ok": True} and answer["ok"] is True:
        return False
    raise _native_unavailable()


def _native_unavailable() -> EvaluationEvidencePackageError:
    return EvaluationEvidencePackageError("output_unavailable", "safe evidence package writing is unavailable")


def _compatibility_archive(profile_bytes: bytes, result_bytes: bytes, manifest_bytes: bytes) -> bytes:
    """Byte-identical serializer for verified older runtime pairings only."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        for name, content in (
            (_PROFILE_NAME, profile_bytes),
            (_RESULT_NAME, result_bytes),
            (_MANIFEST_NAME, manifest_bytes),
        ):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = 0o600 << 16
            archive.writestr(info, content)
    return buffer.getvalue()


def _native_archive(
    profile: Mapping[str, object],
    result: Mapping[str, object],
    profile_bytes: bytes,
    result_bytes: bytes,
    *,
    limit: int,
) -> bytes:
    from .native_process_stop_scope import native_process_stop_requested
    from .native_runner_authority import NativeRunnerAuthorityError, native_runner_authority

    parts = (profile_bytes, result_bytes)
    try:
        answer = native_runner_authority(
            "evaluation_evidence_archive_layout",
            {
                "limit": limit,
                "profile_id": profile["profileId"],
                "result_id": result["resultId"],
                "records": [
                    {"len": len(data), "crc": zlib.crc32(data), "sha256": hashlib.sha256(data).hexdigest()}
                    for data in parts
                ],
            },
        )
    except NativeRunnerAuthorityError as error:
        raise _native_unavailable() from error
    if native_process_stop_requested():
        raise _native_unavailable()
    if answer == {"error": "output_limit"}:
        raise EvaluationEvidencePackageError(
            "output_limit", "evaluation evidence package exceeds the declared output limit"
        )
    if set(answer) != {"schema", "profile", "result", "suffix", "size"} or (
        answer["schema"] != EVALUATION_EVIDENCE_PACKAGE_SCHEMA_VERSION or type(answer["size"]) is not int
    ):
        raise _native_unavailable()
    encoded = [answer[key] for key in ("profile", "result", "suffix")]
    if not all(isinstance(part, str) and len(part) <= 64 * 1024 for part in encoded):
        raise _native_unavailable()
    try:
        first, second, suffix = (bytes.fromhex(part) for part in encoded)
    except (TypeError, ValueError) as error:
        raise _native_unavailable() from error
    size = len(first) + len(second) + len(suffix) + len(profile_bytes) + len(result_bytes)
    if (
        size != answer["size"]
        or size > limit
        or not all(fragment.startswith(b"PK\x03\x04") for fragment in (first, second, suffix))
    ):
        raise _native_unavailable()
    return b"".join((first, profile_bytes, second, result_bytes, suffix))


def build_evaluation_evidence_package(
    profile: EvaluationProfile | Mapping[str, object],
    result: EvaluationResult | Mapping[str, object],
) -> bytes:
    """Return reproducible archive bytes without reading host files or logs."""

    profile_payload, result_payload = _record_payloads(profile, result)
    return _package_bytes(profile_payload, result_payload, portable=False)


def verify_evaluation_evidence_package(data: bytes) -> dict[str, object]:
    """Verify archive integrity and record contracts, without claiming authenticity."""

    if not isinstance(data, bytes) or len(data) > MAX_EVIDENCE_PACKAGE_BYTES:
        raise EvaluationContractError("evaluation evidence package is invalid or oversized")
    try:
        with zipfile.ZipFile(io.BytesIO(data), mode="r") as archive:
            if archive.namelist() != list(_ARCHIVE_NAMES):
                raise EvaluationContractError("evaluation evidence package has unexpected entries")
            entries = archive.infolist()
            if (
                any(info.compress_type != zipfile.ZIP_STORED for info in entries)
                or sum(info.file_size for info in entries) > MAX_EVIDENCE_PACKAGE_BYTES
            ):
                raise EvaluationContractError("evaluation evidence package has an oversized entry")
            profile_bytes = archive.read(_PROFILE_NAME)
            result_bytes = archive.read(_RESULT_NAME)
            manifest_bytes = archive.read(_MANIFEST_NAME)
        profile = json.loads(profile_bytes, object_pairs_hook=reject_duplicate_keys)
        result = json.loads(result_bytes, object_pairs_hook=reject_duplicate_keys)
        manifest = json.loads(manifest_bytes, object_pairs_hook=reject_duplicate_keys)
        if not isinstance(profile, Mapping) or not isinstance(result, Mapping):
            raise EvaluationContractError("evaluation evidence records must be objects")
        profile_payload, result_payload = _record_payloads(profile, result, portable=True)
        expected_manifest = _manifest(profile_payload, result_payload, profile_bytes, result_bytes)
        if manifest != expected_manifest:
            raise EvaluationContractError("evaluation evidence manifest does not match its records")
        if _package_bytes(profile_payload, result_payload, portable=True) != data:
            raise EvaluationContractError("evaluation evidence package is not in canonical form")
        return expected_manifest
    except EvaluationContractError:
        raise
    except (
        OSError,
        UnicodeError,
        ValueError,
        RuntimeError,
        NotImplementedError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
    ) as exc:
        raise EvaluationContractError("evaluation evidence package could not be read") from exc


def write_evaluation_evidence_package(
    profile: EvaluationProfile | Mapping[str, object],
    result: EvaluationResult | Mapping[str, object],
    *,
    output_dir: str | Path,
) -> EvaluationEvidencePackage:
    """Write one archive exclusively under the profile's private temp root."""

    profile_payload, result_payload = _record_payloads(profile, result, portable=True)
    scope = cast(Mapping[str, object], profile_payload["targetScope"])
    declared_root = Path(cast(str, scope["rootPath"]))
    destination_root = Path(output_dir)
    if (
        not destination_root.is_absolute()
        or not _safe_temp_parent(destination_root)
        or os.path.normcase(os.path.realpath(destination_root)) != os.path.normcase(os.path.realpath(declared_root))
    ):
        raise EvaluationEvidencePackageError(
            "output_scope", "evaluation evidence output must be the profile's private temporary root"
        )
    packaged = build_evaluation_evidence_package(profile_payload, result_payload)
    digest = hashlib.sha256(packaged).hexdigest()
    destination = destination_root / f"hol-guard-eval-evidence-{digest[:24]}.zip"
    if os.name == "nt" or not (getattr(os, "O_DIRECTORY", 0) and getattr(os, "O_NOFOLLOW", 0)):
        raise EvaluationEvidencePackageError(
            "output_unavailable", "safe evidence package writing is unavailable on this platform"
        )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    created = False
    directory_fd: int | None = None
    try:
        directory_fd = os.open(destination_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        details = os.fstat(directory_fd)
        if not stat.S_ISDIR(details.st_mode) or details.st_uid != os.getuid() or stat.S_IMODE(details.st_mode) & 0o077:
            raise EvaluationEvidencePackageError(
                "output_scope", "evaluation evidence output must remain a private temporary root"
            )
        descriptor = os.open(destination.name, flags, 0o600, dir_fd=directory_fd)
        created = True
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(packaged)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError as exc:
        # O_EXCL collisions leave created false; never unlink someone else's file.
        if created and directory_fd is not None:
            with suppress(OSError):
                os.unlink(destination.name, dir_fd=directory_fd)
        raise EvaluationEvidencePackageError(
            "output_exists", "evaluation evidence package already exists; refusing to write without overwriting"
        ) from exc
    except OSError as exc:
        if created and directory_fd is not None:
            with suppress(OSError):
                os.unlink(destination.name, dir_fd=directory_fd)
        raise EvaluationEvidencePackageError(
            "write_failed", "unable to write evaluation evidence package safely"
        ) from exc
    finally:
        if directory_fd is not None:
            os.close(directory_fd)
    return EvaluationEvidencePackage(destination, f"sha256:{digest}", len(packaged))


__all__ = [
    "EVALUATION_EVIDENCE_PACKAGE_SCHEMA_VERSION",
    "EVALUATION_PROOF_BOUNDARY",
    "MAX_EVIDENCE_PACKAGE_BYTES",
    "EvaluationEvidencePackage",
    "EvaluationEvidencePackageError",
    "build_evaluation_evidence_package",
    "verify_evaluation_evidence_package",
    "write_evaluation_evidence_package",
]
