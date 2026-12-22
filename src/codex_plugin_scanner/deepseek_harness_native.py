"""Verified native DeepSeek Harness validator; Python supplies file observations."""

from __future__ import annotations

import errno
import json
import os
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


def _preflight(package: NormalizedPackage) -> tuple[str, set[str], _RootIdentity] | None:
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
        root_before = _root_identity(package.root_path)
        root = root_before[0]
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
    return serialized, candidates, root_before


_RootIdentity = tuple[Path, int, int]
_METADATA_KEYS = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")


def _root_identity(root: Path) -> _RootIdentity:
    resolved = root.resolve(strict=True)
    metadata = resolved.stat()
    if not stat.S_ISDIR(metadata.st_mode):
        raise NativeDshValidationError(_ERROR)
    return resolved, metadata.st_dev, metadata.st_ino


def _require_root(root: Path, expected: _RootIdentity) -> None:
    try:
        if _root_identity(root) != expected:
            raise NativeDshValidationError(_ERROR)
    except (OSError, RuntimeError, ValueError):
        raise NativeDshValidationError(_ERROR) from None


def _same_metadata(before: os.stat_result, after: os.stat_result) -> bool:
    return all(getattr(before, key) == getattr(after, key) for key in _METADATA_KEYS)


def _same_long_name_error(error: OSError, path: Path) -> bool:
    return error.errno == errno.ENAMETOOLONG and error.filename == os.fspath(path)


def _observe_leaf(target: Path, leaf: Path) -> bool:
    try:
        before = leaf.lstat()
    except FileNotFoundError:
        # Absence is a completed negative only while it remains absent.
        try:
            leaf.lstat()
        except FileNotFoundError:
            return False
        raise NativeDshValidationError(_ERROR) from None
    except OSError as error:
        if not _same_long_name_error(error, leaf):
            raise
        try:
            leaf.lstat()
        except OSError as second:
            if _same_long_name_error(second, leaf):
                return False
            raise
        raise NativeDshValidationError(_ERROR) from None
    regular = stat.S_ISREG(before.st_mode)
    if regular and target.resolve(strict=True) != leaf:
        raise NativeDshValidationError(_ERROR)
    # A known nonregular leaf (including a dangling or looping symlink) is
    # unsafe. Never resolve its target just to establish that negative fact.
    if not _same_metadata(before, leaf.lstat()):
        raise NativeDshValidationError(_ERROR)
    return regular


def _confirmed_parent_loop(root: Path, parent: Path) -> bool:
    """Confirm the same in-package symlink loop on two observations.

    Different Python versions report pathlib loops as RuntimeError or ELOOP.
    An unrelated resolution error is not a negative file fact. Confirm errno
    and the offending symlink entry without opening any target.
    """

    try:
        os.path.realpath(parent, strict=True)
    except OSError as first:
        if first.errno != errno.ELOOP or not isinstance(first.filename, str):
            return False
        link = Path(first.filename)
        if not link.is_absolute() or ".." in link.parts or not link.is_relative_to(root):
            return False
        directory = _root_identity(link.parent)
        if directory[0] != link.parent:
            return False
        before = link.lstat()
        if not stat.S_ISLNK(before.st_mode):
            return False
        try:
            os.path.realpath(parent, strict=True)
        except OSError as second:
            if second.errno != errno.ELOOP or second.filename != first.filename:
                return False
            _require_root(link.parent, directory)
            return _same_metadata(before, link.lstat())
    return False


def _confirmed_parent_long_name(root: Path, parent: Path) -> bool:
    """Confirm the same invalid name beneath a stable, in-package directory."""
    try:
        os.path.realpath(parent, strict=True)
    except OSError as first:
        if first.errno != errno.ENAMETOOLONG or not isinstance(first.filename, str):
            return False
        entry = Path(first.filename)
        if not entry.is_absolute() or ".." in entry.parts or not entry.is_relative_to(root):
            return False
        directory = _root_identity(entry.parent)
        if directory[0] != entry.parent:
            return False
        try:
            entry.lstat()
        except OSError as observed:
            if not _same_long_name_error(observed, entry):
                return False
        else:
            return False
        try:
            os.path.realpath(parent, strict=True)
        except OSError as second:
            if not _same_long_name_error(second, entry):
                return False
            _require_root(entry.parent, directory)
            return True
    return False


def _regular_path(root: Path, path: str, root_before: _RootIdentity) -> bool:
    """Observe a selected path against the same pinned package generation."""
    try:
        _require_root(root, root_before)
        candidate = Path(path)
        if not path or candidate.is_absolute() or candidate.name in {"", ".."}:
            return False
        target = root_before[0] / candidate
        try:
            parent = target.parent.resolve(strict=True)
        except (FileNotFoundError, NotADirectoryError):
            regular = False
        except (OSError, RuntimeError) as error:
            if isinstance(error, OSError) and error.errno == errno.ENAMETOOLONG:
                if not _confirmed_parent_long_name(root_before[0], target.parent):
                    raise
            else:
                if isinstance(error, OSError) and error.errno != errno.ELOOP:
                    raise
                if not _confirmed_parent_loop(root_before[0], target.parent):
                    raise
            regular = False
        else:
            try:
                parent.relative_to(root_before[0])
            except ValueError:
                regular = False
            else:
                metadata = parent.stat()
                if not stat.S_ISDIR(metadata.st_mode):
                    regular = False
                else:
                    parent_before = (parent, metadata.st_dev, metadata.st_ino)
                    regular = _observe_leaf(target, parent / candidate.name)
                    if _root_identity(target.parent) != parent_before:
                        raise NativeDshValidationError(_ERROR)
        _require_root(root, root_before)
        return regular
    except (OSError, RuntimeError, ValueError):
        raise NativeDshValidationError(_ERROR) from None


def _read_runtime(root: Path, path: str, root_before: _RootIdentity) -> str | None:
    _require_root(root, root_before)
    target = root_before[0] / path
    resolved_before = target.resolve(strict=True)
    resolved_before.relative_to(root_before[0])
    before = target.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise NativeDshValidationError(_ERROR)
    _require_root(root, root_before)
    try:
        text = read_text_file_within_root(
            root_before[0], target, max_bytes=_MAX_SOURCE, expected_identity=(before.st_dev, before.st_ino)
        )
    except UnicodeDecodeError:
        # A successfully opened, stable file that is not UTF-8 cannot export
        # a supported Cordis entry point. Still verify the same file/root
        # below before sending the completed negative fact.
        text = None
    after = target.lstat()
    if (
        not stat.S_ISREG(after.st_mode)
        or not _same_metadata(before, after)
        or target.resolve(strict=True) != resolved_before
    ):
        raise OSError("runtime source changed during read")
    _require_root(root, root_before)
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
    manifest, candidates, root_before = prepared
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
    _require_root(package.root_path, root_before)
    facts = [
        {"path": path, "regular": _regular_path(package.root_path, path, root_before)}
        for path in cast(list[str], paths)
    ]
    source: str | None = None
    if (
        plan["runtime_required"]
        and isinstance(runtime_path, str)
        and _regular_path(package.root_path, runtime_path, root_before)
    ):
        try:
            # Read the same checked descriptor, not a path reopened by the
            # runtime. A refusal after observing a regular file is incomplete
            # evidence, never a completed negative export verdict.
            source = _read_runtime(package.root_path, runtime_path, root_before)
        except (OSError, UnicodeError, RuntimeError, ValueError):
            raise NativeDshValidationError(_ERROR) from None
    _require_root(package.root_path, root_before)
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
    _require_root(package.root_path, root_before)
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
