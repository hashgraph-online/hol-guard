"""Run bounded offline authoring operations on the verified bundled runtime."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import cast

from ..native_runtime import _run_native_process
from ..native_runtime_values import _decode_capabilities
from .errors import BuilderError
from .native_source_compiler import (
    _COMPILER_NAME,
    _MANIFEST_NAME,
    _NATIVE_PACKAGE,
    NativeSourceCompilerError,
)

_CAPABILITY_BYTES = 64 * 1024


@dataclass(frozen=True)
class OfflineAuthoringOperation:
    """Static transport limits and error contract for a known local operation."""

    feature: str
    command: str
    request_bytes: int
    reply_bytes: int
    failure_code: str
    failure_message: str
    limit_code: str
    limit_message: str
    bound_seconds: float = 20.0

    def failure(self) -> BuilderError:
        return BuilderError(self.failure_code, self.failure_message)


def _response(output: str | None, operation: OfflineAuthoringOperation) -> dict[str, object]:
    try:
        value = json.loads(output) if output is not None else None
    except ValueError as error:
        raise operation.failure() from error
    if not isinstance(value, dict):
        raise operation.failure()
    return cast(dict[str, object], value)


def offline_authoring_answer(
    operation: OfflineAuthoringOperation,
    request: Callable[[], Mapping[str, object]],
) -> dict[str, object] | None:
    """Select only a verified bundled helper; do not read requests for unsupported runtimes.

    None means a source checkout or an older verified bundled runtime. A broken
    installation, unverifiable helper or failure after selection is not a fallback.
    """

    # No bundled artifacts is the documented source-checkout/runtime-free path.
    # A broken installation must not masquerade as one.
    for name in (_MANIFEST_NAME, _COMPILER_NAME):
        try:
            (_NATIVE_PACKAGE / name).lstat()
        except FileNotFoundError:
            continue
        except OSError as error:
            raise operation.failure() from error
        break
    else:
        return None
    from ..catalog_delivery.lifecycle import verified_packaged_runtime

    deadline = time.monotonic() + operation.bound_seconds
    try:
        with verified_packaged_runtime() as (manifest, executable):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise operation.failure()
            capabilities = _decode_capabilities(
                _response(
                    _run_native_process(
                        executable,
                        ("capabilities", "--json"),
                        input_text="",
                        timeout_seconds=remaining,
                        output_limit=_CAPABILITY_BYTES,
                    ),
                    operation,
                )
            )
            if (
                capabilities is None
                or capabilities.protocol_version != manifest.get("protocol_version")
                or capabilities.runtime_version != manifest.get("package_version")
                or capabilities.build_sha != manifest.get("source_sha")
            ):
                raise operation.failure()
            if operation.feature not in capabilities.features:
                return None
            payload = json.dumps(dict(request()), ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n"
            if len(payload.encode("utf-8")) > operation.request_bytes:
                raise BuilderError(operation.limit_code, operation.limit_message)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise operation.failure()
            return _response(
                _run_native_process(
                    executable,
                    (operation.command,),
                    input_text=payload,
                    timeout_seconds=remaining,
                    output_limit=operation.reply_bytes,
                    bounded_input_deadline=deadline,
                ),
                operation,
            )
    except NativeSourceCompilerError as error:
        raise operation.failure() from error
