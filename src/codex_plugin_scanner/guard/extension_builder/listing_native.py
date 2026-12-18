"""Send offline listing metadata only to a verified bundled runtime."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from typing import cast

from ..native_runtime import _run_native_process
from ..native_runtime_values import _decode_capabilities
from .errors import BuilderError
from .models import Metadata
from .native_source_compiler import (
    _COMPILER_NAME,
    _MANIFEST_NAME,
    _NATIVE_PACKAGE,
    NativeSourceCompilerError,
)

_FEATURE = "extension-listing-metadata-v1"
_BOUND_SECONDS = 20.0
_REQUEST_BYTES = _REPLY_BYTES = 64 * 1024
_FAILURE = "The verified native listing helper did not return a usable response."


def _response(output: str | None) -> dict[str, object]:
    try:
        value = json.loads(output) if output is not None else None
    except ValueError as error:
        raise BuilderError("listing_native", _FAILURE) from error
    if not isinstance(value, dict):
        raise BuilderError("listing_native", _FAILURE)
    return cast(dict[str, object], value)


def _listing_answer(request: Mapping[str, object]) -> dict[str, object] | None:
    # No bundled artifacts is the documented source-checkout/runtime-free path.
    # A broken installation must not masquerade as one.
    for name in (_MANIFEST_NAME, _COMPILER_NAME):
        try:
            (_NATIVE_PACKAGE / name).lstat()
        except FileNotFoundError:
            continue
        except OSError as error:
            raise BuilderError("listing_native", _FAILURE) from error
        break
    else:
        return None
    from ..catalog_delivery.lifecycle import verified_packaged_runtime

    deadline = time.monotonic() + _BOUND_SECONDS
    try:
        with verified_packaged_runtime() as (manifest, executable):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BuilderError("listing_native", _FAILURE)
            capabilities = _decode_capabilities(
                _response(
                    _run_native_process(
                        executable,
                        ("capabilities", "--json"),
                        input_text="",
                        timeout_seconds=remaining,
                        output_limit=_REPLY_BYTES,
                    )
                )
            )
            if (
                capabilities is None
                or capabilities.protocol_version != manifest.get("protocol_version")
                or capabilities.runtime_version != manifest.get("package_version")
                or capabilities.build_sha != manifest.get("source_sha")
            ):
                raise BuilderError("listing_native", _FAILURE)
            if _FEATURE not in capabilities.features:
                return None
            payload = json.dumps(dict(request), ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n"
            if len(payload.encode("utf-8")) > _REQUEST_BYTES:
                raise BuilderError("listing_limit", "Listing exceeds its byte budget.")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BuilderError("listing_native", _FAILURE)
            return _response(
                _run_native_process(
                    executable,
                    ("listing-metadata",),
                    input_text=payload,
                    timeout_seconds=remaining,
                    output_limit=_REPLY_BYTES,
                    bounded_input_deadline=deadline,
                )
            )
    except NativeSourceCompilerError as error:
        raise BuilderError("listing_native", _FAILURE) from error


def native_listing_template(metadata: Metadata) -> str | None:
    """None means only that no known compatible bundled runtime offers this operation."""
    answer = _listing_answer(
        {
            "schema": "guard.extension-listing-request.v1",
            "operation": "template",
            "extensionId": metadata.contribution_id,
            "kind": metadata.kind,
            "name": metadata.name,
            "homepage": metadata.homepage,
        }
    )
    if answer is None:
        return None
    error = answer.get("error")
    if set(answer) == {"error"} and isinstance(error, dict) and set(error) == {"code", "message"}:
        code, message = error["code"], error["message"]
        if code in (
            "listing_schema",
            "listing_identity",
            "listing_text",
            "listing_url",
            "listing_profile",
            "listing_contributors",
            "listing_references",
            "listing_limit",
        ) and isinstance(message, str):
            raise BuilderError(code, message)
    rendered = answer.get("rendered")
    if set(answer) != {"rendered"} or not isinstance(rendered, str) or not rendered.endswith("\n"):
        raise BuilderError("listing_native", _FAILURE)
    return rendered
