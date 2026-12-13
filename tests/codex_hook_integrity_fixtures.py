"""Codex hook key and manifest writers with no runtime caller, for tests.

The native runtime creates and removes the hook key, signs the manifest and
publishes both; these helpers plant one exact state at a time so tests can
check what the runtime does with it.
"""

from __future__ import annotations

import base64
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from codex_plugin_scanner.guard import codex_hook_authority_record as authority
from codex_plugin_scanner.guard.codex_hook_file_integrity import _native, check_hook_validation_deadline
from codex_plugin_scanner.guard.codex_hook_integrity import (
    HOOK_MANIFEST_MAC_ALGORITHM,
    HookSecretMaterial,
    _home_text,
    _hook_key,
    _hook_key_answer,
    atomic_write_bytes,
    manifest_refusal,
)
from codex_plugin_scanner.guard.local_authority_integrity import sign_local_authority_payload
from codex_plugin_scanner.guard.native_owned import record_codex_mutation_identities
from codex_plugin_scanner.guard.native_transition_files import publication
from codex_plugin_scanner.guard.runtime_transition import assert_transition_mutation_allowed
from tests.codex_hook_paths_support import canonical_manifest_bytes, hook_manifest_path, hook_secret_path

_HOOK_MANIFEST_INTEGRITY_PURPOSE = "codex-managed-hook-manifest"
_PRIVATE_FILE_MODE = 0o600


def load_authenticated_hook_manifest_path(guard_home: Path, path: Path) -> dict[str, object]:
    """Read and authenticate a fixture manifest through the native operation."""
    check_hook_validation_deadline()
    try:
        answer = authority._call(
            {"op": "manifest_load", "guard_home": _home_text(guard_home), "path": os.path.abspath(path)}
        )
        manifest = answer.get("manifest")
        if not isinstance(manifest, dict):
            raise authority.AuthorityRecordRefusedError(authority.RUNTIME_UNAVAILABLE)
    except authority.AuthorityRecordRefusedError as exc:
        check_hook_validation_deadline()
        raise manifest_refusal(exc.reason) from exc
    check_hook_validation_deadline()
    return manifest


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


def load_or_create_hook_secret(guard_home: Path) -> HookSecretMaterial:
    with ordinary_hook_writer(guard_home, hook_secret_path(guard_home), actor="codex.authority-key"):
        return _hook_key("key_ensure", guard_home)


def sign_hook_manifest(unsigned_manifest: dict[str, object], secret: HookSecretMaterial) -> dict[str, object]:
    if "authentication" in unsigned_manifest:
        raise ValueError("Unsigned Codex hook manifests must not contain authentication metadata.")
    generated_at = unsigned_manifest.get("generated_at")
    if not isinstance(generated_at, str) or not generated_at:
        raise ValueError("Unsigned Codex hook manifests require a generation time.")
    payload = dict(unsigned_manifest)
    payload["authentication"] = {
        "algorithm": HOOK_MANIFEST_MAC_ALGORITHM,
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
