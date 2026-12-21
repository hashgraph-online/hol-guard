"""Verified native DeepSeek Harness validator; Python supplies file observations."""

from __future__ import annotations

import json
import stat
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple, cast

from .guard.mdm.runtime_request import runtime_answer
from .guard.native_process_stop_scope import native_process_stop_requested
from .path_support import read_text_file_within_root

if TYPE_CHECKING:
    from .ecosystems.types import NormalizedPackage

_FEATURE = "native-scanner-dsh-validation-v1"
_COMMAND = "scanner-dsh-validation"
_SCHEMA = "guard.scanner-dsh-validation.v1"
_MAX_MANIFEST = 128 * 1024
_MAX_SOURCE = 256 * 1024
_MAX_PATHS = 4096
_MAX_JSON_DEPTH = 64
# guard-runtime-pyjson counts decimal digits, excluding the sign. Comparing
# to this exact bound avoids str() and Python's configurable integer limit.
_MAX_INT_EXCLUSIVE = 10**4300
_MAX_WIRE = 5 * 1024 * 1024
_MAX_OUTPUT = 1024 * 1024
_LIFETIME = 10.0
_ERROR = "Native DeepSeek Harness validation unavailable; no validation decision was returned."


class NativeDshValidation(NamedTuple):
    metadata_ok: bool
    bundle_ok: bool
    patch_ok: bool
    runtime_ok: bool
    runtime_path: str | None
    runtime_required: bool


class NativeDshValidationError(RuntimeError):
    """A selected runtime did not return a complete, verified answer."""


def _unicode_facts(text: str) -> dict[str, int]:
    # Preserve the running Python version's Unicode classification while Rust
    # owns tokenization and semantic-version recognition.
    return {
        char: int(char.isalpha())
        | (int(char.isalnum()) << 1)
        | (int(char.isspace()) << 2)
        | (int(char.isdecimal()) << 3)
        for char in set(text)
        if not char.isascii()
    }


def _encoded(payload: dict[str, object]) -> str:
    try:
        result = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        if len(result.encode("utf-8")) > _MAX_WIRE:
            raise NativeDshValidationError(_ERROR)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise NativeDshValidationError(_ERROR) from None
    return result


def _runtime_candidates(manifest: dict[str, object]) -> set[str] | None:
    """Observe every possible string target, not the selected export.

    An oversized legacy source, too many potential paths or incompatible path
    text must be recognized *before* selecting the native implementation.
    Unselected branches count conservatively; export choice remains native.
    """

    candidates: set[str] = set()
    stack = [manifest.get("main"), manifest.get("exports")]
    examined = 0
    while stack:
        value = stack.pop()
        examined += 1
        if examined > _MAX_PATHS:
            return None
        if isinstance(value, str):
            if target := value.strip():
                if "\x00" in target:
                    return None
                candidates.add(target)
        elif isinstance(value, dict):
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
    return candidates


def _bounded_json_shape(value: object) -> bool:
    """Only send the JSON values which retain their original Python types."""

    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > _MAX_JSON_DEPTH:
            return False
        if type(current) is dict:
            if any(type(key) is not str for key in current):
                return False
            stack.extend((item, depth + 1) for item in current.values())
        elif type(current) is list:
            stack.extend((item, depth + 1) for item in current)
        elif type(current) is int:
            if abs(current) >= _MAX_INT_EXCLUSIVE:
                return False
        elif current is not None and type(current) not in (str, int, float, bool):
            return False
    return True


def _preflight(package: NormalizedPackage) -> tuple[str, set[str]] | None:
    manifest = package.raw_manifest
    if not _bounded_json_shape(manifest):
        return None
    try:
        # Keep original JSON insertion order: Node's fallback conditions are
        # examined in source order. A sorted serde_json object would differ.
        serialized = json.dumps(manifest, ensure_ascii=False, separators=(",", ":"))
        if len(serialized.encode("utf-8")) > _MAX_MANIFEST:
            return None
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return None
    dsh = manifest.get("dsh")
    bundle = dsh.get("bundle") if isinstance(dsh, dict) else None
    patches = bundle.get("patch") if isinstance(bundle, dict) else None
    if isinstance(patches, list) and len(patches) > _MAX_PATHS:
        return None
    candidates = _runtime_candidates(manifest)
    if candidates is None:
        return None
    # Legacy DSH source reads were unbounded. A stable oversized candidate
    # takes the original path before the helper is selected. Never send it
    # to Rust and retry Python after a native refusal.
    try:
        root = package.root_path.resolve(strict=True)
        for path in candidates:
            relative = Path(path)
            # The old runtime can interpret in-root parent or symlink aliases;
            # leave them to the compatibility path without probing an
            # unselected target outside the package.
            if relative.anchor or ".." in relative.parts:
                return None
            target = root
            for part in relative.parts:
                target = target / part
                try:
                    metadata = target.lstat()
                except FileNotFoundError:
                    break
                if stat.S_ISLNK(metadata.st_mode) or (
                    getattr(metadata, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
                ):
                    return None
            else:
                metadata = target.lstat()
                if stat.S_ISREG(metadata.st_mode) and metadata.st_size > _MAX_SOURCE:
                    return None
    except (OSError, RuntimeError, ValueError):
        return None
    return serialized, candidates


def _root_identity(root: Path) -> tuple[Path, int, int]:
    resolved = root.resolve(strict=True)
    metadata = resolved.stat()
    if not stat.S_ISDIR(metadata.st_mode):
        raise NativeDshValidationError(_ERROR)
    return resolved, metadata.st_dev, metadata.st_ino


def _regular_path(root: Path, path: str) -> bool:
    """Observe a selected path without conflating an I/O refusal with absence."""
    try:
        root_before = _root_identity(root)
        candidate = Path(path)
        if not path or candidate.is_absolute():
            return False
        target = root / candidate
        try:
            resolved = target.resolve(strict=True)
        except (FileNotFoundError, NotADirectoryError):
            # Missing leaves or non-directory ancestors are known negatives,
            # but a disappeared or replaced package root is not.
            regular = False
        else:
            try:
                resolved.relative_to(root_before[0])
            except ValueError:
                regular = False
            else:
                # Resolve succeeded. A subsequent lstat failure, including
                # disappearance, means the observation became incomplete.
                metadata = target.lstat()
                regular = stat.S_ISREG(metadata.st_mode)
                if target.resolve(strict=True) != resolved:
                    raise NativeDshValidationError(_ERROR)
        if _root_identity(root) != root_before:
            raise NativeDshValidationError(_ERROR)
        return regular
    except (OSError, RuntimeError, ValueError):
        raise NativeDshValidationError(_ERROR) from None


def _read_runtime(root: Path, path: str) -> str:
    target = root / path
    root_before = root.resolve(strict=True)
    resolved_before = target.resolve(strict=True)
    resolved_before.relative_to(root_before)
    before = target.lstat()
    text = read_text_file_within_root(root, target, max_bytes=_MAX_SOURCE)
    after = target.lstat()
    keys = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    if (
        not stat.S_ISREG(after.st_mode)
        or any(getattr(before, key) != getattr(after, key) for key in keys)
        or target.resolve(strict=True) != resolved_before
        or root.resolve(strict=True) != root_before
    ):
        raise OSError("runtime source changed during read")
    return text


def _phase(reply: object, phase: str, key: str) -> dict[str, object]:
    if (
        not isinstance(reply, dict)
        or set(reply) != {"schema", "phase", key}
        or reply["schema"] != _SCHEMA
        or reply["phase"] != phase
        or not isinstance(reply[key], dict)
    ):
        raise NativeDshValidationError(_ERROR)
    return cast(dict[str, object], reply[key])


def native_validation(package: NormalizedPackage) -> NativeDshValidation | None:
    """Return None before selection only; a selected failure is not a fallback."""

    if native_process_stop_requested():
        raise NativeDshValidationError(_ERROR)
    prepared = _preflight(package)
    if prepared is None:
        return None
    manifest, candidates = prepared
    selected = False
    deadline = time.monotonic() + _LIFETIME

    def dispatched() -> None:
        nonlocal selected
        selected = True

    def request(payload: dict[str, object]) -> dict[str, object] | None:
        encoded = _encoded(payload)

        def build() -> str:
            # Selection occurs before transport, so a deadline expiry after
            # a compatible helper was selected cannot re-enter Python.
            dispatched()
            return encoded

        return runtime_answer(
            _FEATURE,
            _COMMAND,
            build,
            output_limit=_MAX_OUTPUT,
            deadline=deadline,
            bounded_input=True,
            on_dispatch=dispatched,
        )

    base: dict[str, object] = {"schema": _SCHEMA, "manifest": manifest, "unicode": _unicode_facts(manifest)}
    plan_payload = {**base, "phase": "plan"}
    try:
        _encoded(plan_payload)
    except NativeDshValidationError:
        # Input outside the wire contract was never selected.
        return None
    response = request(plan_payload)
    if response is None and not selected:
        if native_process_stop_requested():
            raise NativeDshValidationError(_ERROR)
        return None
    plan = _phase(response, "plan", "plan")
    if (
        set(plan) != {"metadata_ok", "bundle_ok", "patches", "runtime_path", "runtime_required"}
        or any(type(plan[key]) is not bool for key in ("metadata_ok", "bundle_ok", "runtime_required"))
        or not isinstance(paths := plan["patches"], list)
        or len(paths) > _MAX_PATHS
        or any(not isinstance(path, str) or not path or "\x00" in path for path in paths)
    ):
        raise NativeDshValidationError(_ERROR)
    runtime_path = plan["runtime_path"]
    if runtime_path is not None and (
        not isinstance(runtime_path, str) or runtime_path not in candidates or not plan["runtime_required"]
    ):
        raise NativeDshValidationError(_ERROR)
    facts = [{"path": path, "regular": _regular_path(package.root_path, path)} for path in cast(list[str], paths)]
    source: str | None = None
    if plan["runtime_required"] and isinstance(runtime_path, str) and _regular_path(package.root_path, runtime_path):
        try:
            # Read the same checked descriptor, not a path reopened by the
            # runtime. A refusal after observing a regular file is incomplete
            # evidence, never a completed negative export verdict.
            source = _read_runtime(package.root_path, runtime_path)
        except (OSError, UnicodeError, RuntimeError, ValueError):
            raise NativeDshValidationError(_ERROR) from None
    response = request(
        {
            **base,
            "phase": "finish",
            "patches": facts,
            "runtime_path": runtime_path,
            "source": source,
            "unicode": {**_unicode_facts(manifest), **_unicode_facts(source or "")},
        }
    )
    result = _phase(response, "finish", "validation")
    if (
        set(result) != {"metadata_ok", "bundle_ok", "patch_ok", "runtime_ok", "runtime_path", "runtime_required"}
        or any(
            type(result[key]) is not bool
            for key in ("metadata_ok", "bundle_ok", "patch_ok", "runtime_ok", "runtime_required")
        )
        or any(result[key] != plan[key] for key in ("metadata_ok", "bundle_ok", "runtime_path", "runtime_required"))
        or (result["runtime_ok"] and plan["runtime_required"] and source is None)
        or (not plan["runtime_required"] and not result["runtime_ok"])
        or result["patch_ok"] != bool(facts and all(fact["regular"] for fact in facts))
    ):
        raise NativeDshValidationError(_ERROR)
    return NativeDshValidation(**cast(dict[str, Any], result))
