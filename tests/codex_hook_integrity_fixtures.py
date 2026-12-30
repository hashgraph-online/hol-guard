"""Codex hook integrity fixtures for native runtime tests.

The native runtime creates and removes the hook key, signs the manifest and
publishes both; these helpers plant one exact state at a time so tests can
check what the runtime does with it.
"""

from __future__ import annotations

import base64
import os
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from ci.gauntlet.local_authority_fixture import sign_local_authority_payload
from codex_plugin_scanner.guard import codex_hook_authority_record as authority
from codex_plugin_scanner.guard import codex_hook_file_integrity, codex_hook_runtime_trust
from codex_plugin_scanner.guard.codex_hook_file_integrity import (
    CodexHookIntegrityError,
    active_hook_validation_deadline,
    check_hook_validation_deadline,
)
from codex_plugin_scanner.guard.codex_hook_launch_runtime import isolated_hook_environment, native_launcher_call
from codex_plugin_scanner.guard.native_caller import frozen_contract_active, hook_python
from codex_plugin_scanner.guard.native_owned import record_codex_mutation_identities
from codex_plugin_scanner.guard.native_transition_files import publication
from codex_plugin_scanner.guard.runtime_transition import assert_transition_mutation_allowed
from tests.codex_hook_paths_support import canonical_manifest_bytes, hook_manifest_path, hook_secret_path

if TYPE_CHECKING:
    from codex_plugin_scanner.guard.native_daemon_peer import DaemonArtifactBinding

_HOOK_MANIFEST_INTEGRITY_PURPOSE = "codex-managed-hook-manifest"
_PRIVATE_FILE_MODE = 0o600


_IO_REASON = "codex_hook_integrity_io_error"
_IO_MESSAGE = "Guard could not verify the Codex hook installation; run repair and inspect file permissions."
_TIMEOUT_SECONDS = 30.0


def _native(op: str, **fields: object) -> dict[str, object]:
    """Bound every integrity call and its reply by the active validation deadline."""

    from codex_plugin_scanner.guard.native_runner_authority import native_runner_authority

    check_hook_validation_deadline()
    roots = codex_hook_file_integrity._python_package_roots()
    request = {"op": op, "package_roots": [str(root) for root in roots], **fields}
    try:
        answer = native_runner_authority(
            "codex_hook_file_integrity",
            request,
            timeout_seconds=_TIMEOUT_SECONDS,
            deadline_monotonic=active_hook_validation_deadline(),
        )
    except (OSError, ValueError) as exc:
        check_hook_validation_deadline()
        raise CodexHookIntegrityError(_IO_REASON, _IO_MESSAGE) from exc
    check_hook_validation_deadline()
    error = answer.get("error")
    if isinstance(error, dict):
        reason, message = error.get("reason"), error.get("message")
        if isinstance(reason, str) and isinstance(message, str):
            raise CodexHookIntegrityError(reason, message)
    if answer.get("ok") is not True or error is not None:
        raise CodexHookIntegrityError(_IO_REASON, _IO_MESSAGE)
    return answer


def load_authenticated_hook_manifest_path(guard_home: Path, path: Path) -> dict[str, object]:
    """Read and authenticate a fixture manifest through the native operation."""
    check_hook_validation_deadline()
    try:
        answer = authority._call(
            {"op": "manifest_load", "guard_home": os.path.abspath(guard_home), "path": os.path.abspath(path)}
        )
        manifest = answer.get("manifest")
        if not isinstance(manifest, dict):
            raise authority.AuthorityRecordRefusedError(authority.RUNTIME_UNAVAILABLE)
    except authority.AuthorityRecordRefusedError as exc:
        check_hook_validation_deadline()
        raise CodexHookIntegrityError.from_reason("manifest", exc.reason) from exc
    check_hook_validation_deadline()
    return manifest


def atomic_write_bytes(path: Path, payload: bytes, *, mode: int, private: bool) -> None:
    """Seed a fixture file through the native publisher."""
    publication(
        "write",
        path.parent,
        path=os.path.abspath(path.expanduser()),
        payload=base64.b64encode(payload).decode("ascii"),
        mode=mode,
        private=private,
    )


def atomic_write_text(path: Path, text: str, *, mode: int = _PRIVATE_FILE_MODE) -> None:
    atomic_write_bytes(path, text.encode("utf-8"), mode=mode, private=False)


def _identity(answer: dict[str, object]) -> dict[str, object]:
    identity = answer["identity"]
    assert isinstance(identity, dict)
    return identity


def describe_regular_file(path: Path, *, role: str, executable_required: bool) -> dict[str, object]:
    return _identity(
        _native(
            "describe_regular",
            path=str(path.expanduser()),
            role=role,
            executable_required=executable_required,
        )
    )


def describe_executable_file(path: Path, *, role: str) -> dict[str, object]:
    return _identity(_native("describe_executable", path=str(path.expanduser()), role=role))


def validate_regular_file(path: Path, *, role: str, executable_required: bool) -> os.stat_result:
    _native("validate", path=str(path), role=role, executable_required=executable_required)
    return path.lstat()


@contextmanager
def ordinary_hook_writer(guard_home: Path, target: Path, *, actor: str) -> Iterator[None]:
    """Hold installation ownership for fixture writes that use individual native operations."""
    from codex_plugin_scanner.guard.native_owned import codex_install_transaction

    assert_transition_mutation_allowed(guard_home)
    with codex_install_transaction(guard_home, target, actor=actor):
        assert_transition_mutation_allowed(guard_home)
        yield


@dataclass(frozen=True, slots=True)
class HookKeyIdentity:
    installation_id: str
    key_id: str
    fingerprint: str
    guard_home: Path = field(compare=False)


def _hook_key_answer(op: str, guard_home: Path) -> dict[str, object]:
    try:
        return authority._call({"op": op, "guard_home": os.path.abspath(guard_home)})
    except authority.AuthorityRecordRefusedError as exc:
        raise CodexHookIntegrityError.from_reason("key", exc.reason) from exc


def _hook_key(op: str, guard_home: Path) -> HookKeyIdentity:
    answer = _hook_key_answer(op, guard_home)
    installation, key, fingerprint = (answer[name] for name in ("installation_id", "key_id", "fingerprint"))
    assert isinstance(installation, str) and installation
    assert isinstance(key, str) and key
    assert isinstance(fingerprint, str) and fingerprint
    return HookKeyIdentity(installation, key, fingerprint, guard_home)


def load_hook_secret(guard_home: Path) -> HookKeyIdentity:
    return _hook_key("key_identity", guard_home)


def load_or_create_hook_secret(guard_home: Path) -> HookKeyIdentity:
    with ordinary_hook_writer(guard_home, hook_secret_path(guard_home), actor="codex.authority-key"):
        return _hook_key("key_ensure", guard_home)


def sign_hook_manifest(unsigned_manifest: dict[str, object], secret: HookKeyIdentity) -> dict[str, object]:
    if "authentication" in unsigned_manifest:
        raise ValueError("Unsigned Codex hook manifests must not contain authentication metadata.")
    generated_at = unsigned_manifest.get("generated_at")
    if not isinstance(generated_at, str) or not generated_at:
        raise ValueError("Unsigned Codex hook manifests require a generation time.")
    payload = dict(unsigned_manifest)
    payload["authentication"] = {
        "algorithm": "hmac-sha256",
        **sign_local_authority_payload(
            payload,
            key_home=os.path.abspath(secret.guard_home),
            key_id=secret.key_id,
            purpose=_HOOK_MANIFEST_INTEGRITY_PURPOSE,
            signed_at=generated_at,
        ),
    }
    return payload


def write_hook_manifest(guard_home: Path, config_path: Path, manifest: dict[str, object]) -> Path:
    with ordinary_hook_writer(guard_home, config_path, actor="codex.authority-manifest"):
        path = hook_manifest_path(guard_home, config_path)
        atomic_write_bytes(path, canonical_manifest_bytes(manifest) + b"\n", mode=_PRIVATE_FILE_MODE, private=True)
        return path


def remove_hook_manifest(guard_home: Path, config_path: Path) -> None:
    with ordinary_hook_writer(guard_home, config_path, actor="codex.remove-manifest"):
        publication("remove_manifest", guard_home, config=os.path.abspath(config_path.expanduser()))


def remove_hook_secret_if_unused(guard_home: Path) -> None:
    """Remove the private key after an explicit uninstall removes its last manifest."""

    with ordinary_hook_writer(guard_home, hook_secret_path(guard_home), actor="codex.remove-unused-key"):
        if _hook_key_answer("key_remove_if_unused", guard_home).get("removed") is True:
            record_codex_mutation_identities(
                [
                    {
                        "operation": "remove_unused_key",
                        "path": str(hook_secret_path(guard_home)),
                        "before_present": True,
                        "after_present": False,
                        "before_digest": None,
                        "after_digest": None,
                    }
                ]
            )


def restore_private_file(path: Path, payload: bytes | None) -> None:
    publication(
        "restore",
        path.parent,
        path=os.path.abspath(path.expanduser()),
        payload=None if payload is None else base64.b64encode(payload).decode("ascii"),
    )


_LAUNCH_INVALID = "codex_hook_launch_invalid"


@dataclass(frozen=True, slots=True)
class TrustedCodexHookLaunch:
    """Authenticated launch facts without a child execution interface."""

    cwd: Path
    environment: Mapping[str, str]
    deadline_monotonic: float | None = None


def _checked(op: str, **fields: object) -> dict[str, object]:
    try:
        return _native(op, **fields)
    except CodexHookIntegrityError as exc:
        if exc.reason == _LAUNCH_INVALID:
            raise ValueError(exc.message) from exc
        if exc.message == exc.reason:
            # The runtime names a manifest refusal by its reason alone.
            raise CodexHookIntegrityError.from_reason("manifest", exc.reason) from exc
        raise


def _private_hook_runtime_cwd(manifest_path: Path) -> Path:
    """Return the authenticated manifest's private Guard-owned directory."""
    answer = native_launcher_call({"op": "private_runtime_cwd", "manifest_path": str(manifest_path)})
    if answer is None:
        raise ValueError("managed Codex hook runtime directory is unavailable")
    message = answer.get("error")
    if isinstance(message, str):
        raise ValueError(message)
    path = answer.get("path")
    if not isinstance(path, str):
        raise ValueError("managed Codex hook runtime directory is unavailable")
    return Path(path)


def validate_codex_hook_launch(
    *,
    manifest_path: str | Path,
    state_path: str | Path,
    fallback_command: Sequence[str],
    start_command: Sequence[str],
    config_json: str,
    expected_artifact: DaemonArtifactBinding | None = None,
) -> TrustedCodexHookLaunch:
    """Have the native runtime authenticate one launch, then carry its context."""

    frozen = None
    if expected_artifact is not None:
        artifact = expected_artifact.request()
        artifact["sha256"] = artifact.pop("executable_sha256")
        frozen = {"executable": artifact["executable"], "artifact": artifact}
    if frozen_contract_active():
        if frozen is None:
            frozen = {"executable": hook_python(), "artifact": None}
    elif frozen is not None:
        raise ValueError("A retained executable requires a frozen launch contract.")

    _checked(
        "launch",
        manifest_path=str(manifest_path),
        state_path=str(state_path),
        fallback_command=list(fallback_command),
        start_command=list(start_command),
        config_json=config_json,
        runtime_path=str(Path(codex_hook_runtime_trust.__file__)),
        frozen=frozen,
    )
    return TrustedCodexHookLaunch(
        cwd=_private_hook_runtime_cwd(Path(manifest_path)),
        environment=isolated_hook_environment(),
        deadline_monotonic=active_hook_validation_deadline(),
    )
