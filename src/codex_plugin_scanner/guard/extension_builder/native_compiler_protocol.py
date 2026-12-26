"""The bounded JSON request and answer exchanged with the packaged compiler."""

from __future__ import annotations

import json
from collections.abc import Mapping

# Mirrors `MAX_SOURCE_INPUT_BYTES` in rust/crates/guard-command, which is what
# the compiler front end's own stdin readers enforce. Every subcommand this
# module spawns is dispatched by `source_cli` before the runtime's resident
# path, so the smaller `MAX_NATIVE_REQUEST_BYTES` the resident protocol uses is
# not the bound these requests are read against.
_MAX_REQUEST_BYTES = 8 * 1024 * 1024
# Mirrors `MAX_NATIVE_REQUEST_BYTES` in rust/crates/guard-contracts. The pack
# lifecycle subcommand is read by the runtime's own `read_stdin_bounded`, not
# by `source_cli`, so it is held to this smaller frame. Keeping both numbers
# here is what lets one transport refuse each request against the bound the
# process it is about to spawn will actually read it against.
_MAX_NATIVE_REQUEST_BYTES = 6 * 1024 * 1024
# The token the runtime writes to stderr, with an empty stdout, when a request
# it reads on the resident path is past the bound that path enforces. A
# compiler subcommand refuses an oversized request with a token it also uses
# for malformed input, so that one cannot be read as a size refusal; the
# pre-spawn check below is what classifies these.
_REQUEST_TOO_LARGE_CODE = "native_request_too_large"
_MAX_OUTPUT_BYTES = 64 * 1024 * 1024


class NativeSourceCompilerError(RuntimeError):
    """Raised when the packaged compiler cannot be verified or completed."""

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        pointer: str | None = None,
        returncode: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.pointer = pointer
        self.returncode = returncode


class NativeRequestTooLargeError(NativeSourceCompilerError):
    """The request Guard built is larger than the native runtime will read.

    Carried as its own type so callers classify it structurally. Nothing about
    the installed files is wrong here: the request is assembled from local
    Guard state, so reinstalling the package cannot change its size and a
    retry rebuilds the identical, identically oversized request.
    """

    def __init__(self, message: str, *, returncode: int | None = None) -> None:
        super().__init__(message, code=_REQUEST_TOO_LARGE_CODE, returncode=returncode)


def _reject_oversized_request(
    payload: bytes,
    limit: int = _MAX_REQUEST_BYTES,
    *,
    subcommand: str | None = None,
) -> None:
    """Refuse a request the runtime would refuse, before spawning it.

    The two numbers go in the message because they are the only thing that
    tells an operator anything: the refusal is reported to them as local Guard
    data having outgrown one request, and `failure_detail` carries this text
    into the daemon log. A cause code alone would say that it grew without
    saying which request carried it or how far past the bound it got. Neither
    number is a path or a secret.
    """
    if len(payload) > limit:
        raise NativeRequestTooLargeError(
            f"{subcommand or 'compiler'} request is {len(payload)} bytes, past the {limit} byte native input bound"
        )


def _canonical_request(request: Mapping[str, object]) -> bytes:
    if not isinstance(request, Mapping):
        raise NativeSourceCompilerError("compiler request must be an object")
    try:
        encoded = (
            json.dumps(
                dict(request), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
            ).encode("utf-8")
            + b"\n"
        )
    except (TypeError, ValueError) as exc:
        raise NativeSourceCompilerError("compiler request is not canonical JSON") from exc
    _reject_oversized_request(encoded)
    return encoded


def _decode_output(
    stdout: bytes,
    *,
    returncode: int,
    stderr: bytes,
) -> dict[str, object]:
    if len(stdout) > _MAX_OUTPUT_BYTES:
        raise NativeSourceCompilerError("source compiler output exceeds the accepted bound", returncode=returncode)
    try:
        value = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        detail = stderr[:512].decode("utf-8", errors="replace")
        # A runtime that refused the request as oversized answers with an empty
        # stdout and this token on stderr. Without it the failure reads as
        # unparseable output, which a caller cannot tell from a broken install.
        if _REQUEST_TOO_LARGE_CODE in detail:
            raise NativeRequestTooLargeError(
                "source compiler refused the request as too large", returncode=returncode
            ) from exc
        raise NativeSourceCompilerError(
            f"source compiler returned invalid JSON{(': ' + detail) if detail else ''}", returncode=returncode
        ) from exc
    if not isinstance(value, dict):
        raise NativeSourceCompilerError("source compiler response must be an object", returncode=returncode)
    if returncode != 0:
        code = value.get("code")
        pointer = value.get("pointer")
        raise NativeSourceCompilerError(
            f"source compiler rejected the request: {code or 'unknown'}",
            code=code if isinstance(code, str) else None,
            pointer=pointer if isinstance(pointer, str) else None,
            returncode=returncode,
        )
    return value
