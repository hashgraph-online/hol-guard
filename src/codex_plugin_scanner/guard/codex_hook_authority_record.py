"""Seal and open signed Codex hook authority records through the native runtime.

The runtime owns what each record may contain and whether it opens: the
pending publication inverse, the retained authority receipt and the repair
and inverse review requests. The runtime also creates, reads and removes the
Codex hook key itself. Callers name the Guard home and supply record bodies
or exact private review paths, then raise refusals with their own error type.
No answer is a refusal.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Literal

_FEATURE = "native-codex-hook-authority-record-v1"
_REVIEW_REQUEST_ASSEMBLY = "codex-hook-review-request-assembly-v1"
_REVIEW_REQUEST_FILE = "codex-hook-review-request-file-v1"
_REVIEW_REQUEST_CREATE = "codex-hook-review-request-create-v1"
_REVIEW_INVERSE_REBUILD = "codex-hook-inverse-request-rebuild-v1"
_SCHEMA = "codex-hook-authority-record.v1"
_TIMEOUT_SECONDS = 10.0
# Records stay under 24 MiB of ASCII; the answer carries one as a JSON string.
_OUTPUT_LIMIT = 64 * 1024 * 1024
RUNTIME_UNAVAILABLE = "runtime_unavailable"

RecordKind = Literal["recovery", "receipt", "repair_request", "inverse_request"]


if TYPE_CHECKING:
    from .codex_hook_integrity import HookSecretMaterial as HookKey
    from .mdm.runtime_request import RequestWithFeatures


class AuthorityRecordRefusedError(Exception):
    """The runtime refused a record, or did not answer."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def seal_review_request(
    kind: Literal["repair_request", "inverse_request"],
    hook_key: HookKey,
    *,
    guard_home: str,
    config_path: str,
    operation_id: str,
    plan: Mapping[str, object],
    subject: object,
) -> bytes:
    """Have the selected runtime assemble and sign a captured review request."""
    from .mdm.runtime_request import RequestWithFeatures
    from .native_transition_files import request_policy

    now = time.monotonic()

    def build(features: tuple[str, ...]) -> dict[str, object]:
        request = _request_fields("seal_review_request", kind, hook_key)
        request["signed_at"] = operation_id
        context = {"guard_home": guard_home, "config_path": config_path}
        contents = {"plan": dict(plan), "subject": subject}
        if _REVIEW_REQUEST_ASSEMBLY in features:
            return {**request, **context, "now_monotonic": now, "payload": contents}
        # An older package still accepts the original signed-record request.
        stamp = request_policy("stamp", now=now)
        schema = "hol-guard.codex-authority-repair-request.v1"
        if kind == "inverse_request":
            schema = "hol-guard.codex-publication-inverse-request.v1"
        return {
            **request,
            "op": "seal",
            "payload": {
                "schema": schema,
                **context,
                **contents,
                "installation_id": hook_key.installation_id,
                "created_monotonic": stamp["created"],
                "expires_monotonic": stamp["expires"],
            },
        }

    return _sealed_bytes(_call(RequestWithFeatures(build)))


def _sealed_bytes(answer: Mapping[str, object]) -> bytes:
    text = answer.get("text")
    if not isinstance(text, str):
        raise AuthorityRecordRefusedError(RUNTIME_UNAVAILABLE)
    return text.encode("ascii")


def open_authority_record(
    kind: RecordKind,
    raw: bytes | str,
    hook_key: HookKey,
    *,
    guard_home: str,
    config_path: str | None = None,
    live_config_conflict: bool = False,
) -> tuple[dict[str, object], str]:
    """Authenticate a record; return its payload without authentication and its signed_at."""

    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    except UnicodeDecodeError as exc:
        raise AuthorityRecordRefusedError("undecodable") from exc
    request: dict[str, object] = {"text": text, "guard_home": guard_home}
    if config_path is not None:
        request["config_path"] = config_path
    if live_config_conflict:
        request["live_config_conflict"] = True
    if kind in ("repair_request", "inverse_request"):
        request["now_monotonic"] = time.monotonic()
    answer = _ask("open", kind, hook_key, request)
    payload, signed_at = answer.get("payload"), answer.get("signed_at")
    if not isinstance(payload, dict) or not isinstance(signed_at, str):
        raise AuthorityRecordRefusedError(RUNTIME_UNAVAILABLE)
    return payload, signed_at


def authenticated_manifest(
    guard_home: str,
    *,
    path: str | None = None,
    text: str | None = None,
    key_id: str | None = None,
    installation_id: str | None = None,
) -> dict[str, object]:
    """The runtime authenticates the manifest at `path`, or captured `text`."""

    request: dict[str, object] = {"guard_home": guard_home}
    if path is not None:
        request.update(op="manifest_load", path=path)
    else:
        request.update(op="manifest_authenticate", text=text)
        if key_id is not None:
            request.update(key_id=key_id, installation_id=installation_id)
    manifest = _call(request).get("manifest")
    if not isinstance(manifest, dict):
        raise AuthorityRecordRefusedError(RUNTIME_UNAVAILABLE)
    return manifest


def _request_fields(op: str, kind: RecordKind, hook_key: HookKey) -> dict[str, object]:
    return {
        "schema": _SCHEMA,
        "op": op,
        "kind": kind,
        "key_home": str(hook_key.guard_home),
        "key_id": hook_key.key_id,
        "installation_id": hook_key.installation_id,
    }


def _ask(op: str, kind: RecordKind, hook_key: HookKey, request: dict[str, object]) -> dict[str, object]:
    return _call({**_request_fields(op, kind, hook_key), **request})


def hook_key_answer(
    op: Literal["key_identity", "key_ensure", "key_remove_if_unused"], guard_home: str
) -> dict[str, object]:
    """The runtime's answer for the Codex hook key under `guard_home`; never the key itself."""

    return _call({"op": op, "guard_home": guard_home})


def _call(request: dict[str, object] | RequestWithFeatures, *, deadline: float | None = None) -> dict[str, object]:
    from .codex_hook_file_integrity import active_hook_validation_deadline
    from .mdm.runtime_request import runtime_answer

    rpc_deadline = deadline if deadline is not None else time.monotonic() + _TIMEOUT_SECONDS
    bounds = [rpc_deadline, active_hook_validation_deadline()]
    try:
        answer = runtime_answer(
            _FEATURE,
            "codex-hook-authority-record",
            {"schema": _SCHEMA, **request} if isinstance(request, dict) else request,
            output_limit=_OUTPUT_LIMIT,
            deadline=min(bound for bound in bounds if bound is not None),
        )
    except (TypeError, ValueError) as exc:
        raise AuthorityRecordRefusedError("invalid") from exc
    if not isinstance(answer, dict):
        raise AuthorityRecordRefusedError(RUNTIME_UNAVAILABLE)
    error = answer.get("error")
    if isinstance(error, str):
        raise AuthorityRecordRefusedError(error)
    return answer


def _review_request_call(
    feature: str, fields: Callable[[], dict[str, object]], deadline: float
) -> dict[str, object] | None:
    from .mdm.runtime_request import RequestWithFeatures

    sent = False

    def build(features: tuple[str, ...]) -> dict[str, object] | None:
        nonlocal sent
        if feature not in features:
            return None
        sent = True
        return {"schema": _SCHEMA, **fields()}

    try:
        return _call(RequestWithFeatures(build), deadline=deadline)
    except AuthorityRecordRefusedError:
        if not sent:
            return None
        raise


def read_review_request_file(
    path: str,
    expected_sha256: str,
    *,
    kind: Literal["repair_request", "inverse_request"] | None,
    guard_home: str,
    config_path: str,
    deadline: float,
) -> dict[str, object] | None:
    """Open a captured request, or recheck its digest when kind is absent."""

    def fields() -> dict[str, object]:
        request: dict[str, object] = {
            "op": "review_request_file",
            "path": path,
            "expected_sha256": expected_sha256,
        }
        if kind is None:
            request["verify_only"] = True
        else:
            request.update(kind=kind, guard_home=guard_home, config_path=config_path, now_monotonic=time.monotonic())
        return request

    return _review_request_call(_REVIEW_REQUEST_FILE, fields, deadline)


def create_review_request_file(
    path: str,
    *,
    kind: Literal["repair_request", "inverse_request"],
    guard_home: str,
    config_path: str,
    operation_id: str,
    plan: Mapping[str, object],
    subject: object,
    deadline: float,
) -> dict[str, object] | None:
    """Sign, exclusively create, and read back a review artifact in the launcher."""

    def fields() -> dict[str, object]:
        now = time.monotonic()
        return {
            "op": "create_review_request_file",
            "path": path,
            "kind": kind,
            "guard_home": guard_home,
            "config_path": config_path,
            "signed_at": operation_id,
            "now_monotonic": now,
            "budget_ms": max(0, int((deadline - now) * 1000)),
            "payload": {"plan": dict(plan), "subject": subject},
        }

    return _review_request_call(_REVIEW_REQUEST_CREATE, fields, deadline)


def rebuild_reviewed_inverse(arguments: Callable[[], dict[str, object]], deadline: float) -> dict[str, object] | None:
    """Rebuild the reviewed inverse in the launcher that advertised the operation."""
    return _review_request_call(
        _REVIEW_INVERSE_REBUILD,
        lambda: {"op": "rebuild_reviewed_inverse", "inverse_request": arguments()},
        deadline,
    )


__all__ = [
    "RUNTIME_UNAVAILABLE",
    "AuthorityRecordRefusedError",
    "authenticated_manifest",
    "create_review_request_file",
    "hook_key_answer",
    "open_authority_record",
    "read_review_request_file",
    "rebuild_reviewed_inverse",
    "seal_review_request",
]
