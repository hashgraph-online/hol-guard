"""Pinned offline scanner helper selection. No replay after uncertainty."""

from __future__ import annotations

import time
from dataclasses import dataclass

from codex_plugin_scanner.guard import native_runtime as native
from codex_plugin_scanner.guard.native_process_stop_scope import native_process_stop_requested
from codex_plugin_scanner.guard.native_runtime_absence import native_runtime_hostless
from codex_plugin_scanner.guard.native_runtime_values import NativeRuntimeIdentity

from .security_wire import MAX_WIRE, SecurityProjectionError

FEATURE = "native-scanner-security-category-v1"
COMMAND = "scanner-security-category"


def _time(deadline):
    if native_process_stop_requested() or time.monotonic() >= deadline:
        raise SecurityProjectionError("Native security scanner selection unavailable")


def _compatible(status):
    return status.available and status.compatible and status.identity is not None and status.capabilities is not None


@dataclass(frozen=True)
class Runtime:
    identity: NativeRuntimeIdentity
    bundled: bool

    def verify(self, deadline):
        _time(deadline)
        status = (
            native.native_bundled_helper_status(deadline_monotonic=deadline)
            if self.bundled
            else native.native_runtime_status(deadline_monotonic=deadline)
        )
        _time(deadline)
        if (
            not _compatible(status)
            or status.identity != self.identity
            or status.capabilities is None
            or FEATURE not in status.capabilities.features
            or (self.bundled and status.manifest is None)
        ):
            raise SecurityProjectionError("Native security scanner identity changed")

    def call(self, wire: bytes, *, deadline: float) -> bytes:
        if len(wire) > MAX_WIRE:
            raise SecurityProjectionError("Native security scanner request too large")
        self.verify(deadline)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SecurityProjectionError("Native security scanner deadline expired")
        try:
            output = native._run_native_process(
                self.identity.path,
                (COMMAND, "--stdin"),
                input_text=wire.decode("ascii"),
                timeout_seconds=remaining,
                output_limit=2 * 1024 * 1024,
                bounded_input_deadline=deadline,
            )
        except (OSError, RuntimeError, ValueError, UnicodeError) as exc:
            raise SecurityProjectionError("Native security scanner request failed") from exc
        if output is None:
            raise SecurityProjectionError("Native security scanner receipt unavailable")
        self.verify(deadline)
        result = output.encode("utf-8")
        _time(deadline)
        return result


def select(*, deadline: float) -> Runtime | None:
    """None means verified prior capability or positively hostless source tree."""
    _time(deadline)
    hostless = native_runtime_hostless()
    _time(deadline)
    selected = native.native_runtime_status(deadline_monotonic=deadline)
    _time(deadline)
    if _compatible(selected):
        if selected.identity is None or selected.capabilities is None:
            raise SecurityProjectionError("Native security scanner selection failed")
        if FEATURE in selected.capabilities.features:
            return Runtime(selected.identity, False)
        helper = native.native_bundled_helper_status(deadline_monotonic=deadline)
        _time(deadline)
        if _compatible(helper) and helper.manifest is not None:
            if helper.identity is None or helper.capabilities is None:
                raise SecurityProjectionError("Native security scanner selection failed")
            if FEATURE in helper.capabilities.features:
                return Runtime(helper.identity, True)
            return None
        candidate = native._bundled_runtime_candidate()
        _time(deadline)
        if selected.manifest is not None and selected.identity.path == candidate:
            return None
        # A positively absent bundled helper permits the already-verified
        # previous-runtime compatibility path; a rejected candidate does not.
        try:
            candidate.lstat()
        except FileNotFoundError:
            try:
                candidate.with_name("runtime-manifest.json").lstat()
            except FileNotFoundError:
                _time(deadline)
                return None
            except OSError as exc:
                raise SecurityProjectionError("Native security scanner manifest unreadable") from exc
        except OSError as exc:
            raise SecurityProjectionError("Native security scanner helper unreadable") from exc
        raise SecurityProjectionError("Native security scanner helper could not be verified")
    if (
        not selected.available
        and selected.identity is None
        and selected.mode != "force"
        and hostless
        and native_runtime_hostless()
    ):
        _time(deadline)
        return None
    raise SecurityProjectionError("Native security scanner selection failed")
