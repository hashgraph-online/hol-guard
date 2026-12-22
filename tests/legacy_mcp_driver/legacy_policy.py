"""Transport for the native MCP tool-call policy owner.

Rust decides every non-package MCP tool-call verdict: current floors, provider
and account review, temporary choices, saved reuse, claim disposition, and the
fresh post-claim authority. The resident op is observation driven. It names
the next effect it needs (a store read, the one-shot claim, a fresh authority
refresh); this module runs exactly that effect, appends the result, and asks
again until Rust answers ``ok``. Python never recomputes or overrides a
verdict and never retries an uncertain claim.

Anything but a bound, strictly decoded answer raises
``NativeMcpToolPolicyError`` (a ``ValueError``), so callers fail closed.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Mapping
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from codex_plugin_scanner.guard.native_context import (
    _canonical_request_sha256,
    _resolve_digest_home,
    bind_context_digest_home,
    ensure_resident_prerequisite,
    reset_context_digest_home,
)
from codex_plugin_scanner.guard.native_execution import _resident_request
from codex_plugin_scanner.guard.native_mcp_tool_evidence import _arguments_dto
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.native_runtime_resilience import (
    native_record_resident_failure,
    native_record_resident_success,
)
from codex_plugin_scanner.guard.runtime.json_safe_copy import json_safe_copy

if TYPE_CHECKING:
    from codex_plugin_scanner.guard.config import GuardConfig
    from codex_plugin_scanner.guard.models import GuardArtifact
    from codex_plugin_scanner.guard.store import GuardStore

NATIVE_MCP_TOOL_POLICY_FEATURE = "mcp-tool-policy-decide-v1"
_REQUEST_SCHEMA = "guard-mcp-tool-policy-decide-request.v1"
_RESULT_SCHEMA = "guard-mcp-tool-policy-decide-result.v1"
_OPERATION = "mcp_tool_policy_decide"
_UNAVAILABLE = "native_mcp_tool_policy_unavailable"
_RESIDENT_CODE = re.compile(r"^native_mcp_tool_policy_decide_[a-z_]{1,64}$")
_CONNECTOR_SETUP_KEYS = frozenset({"reason_code", "identity_hash", "surface", "name", "queue_group_id"})
_NON_RECOGNITION_SOURCES = frozenset({"policy", "heuristic"})
_OPTIONAL_PAYLOAD_KEYS = frozenset({"proxy", "connector_setup", "effect_class"})
_EFFECT_CLASS = re.compile(r"^(unknown|[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*){1,3})$")
_IDENTITY_HASH = re.compile(r"^[0-9a-f]{64}$")
_MAX_REQUEST_BYTES = 4 * 1024 * 1024
_MAX_ROUNDS = 64
_TIMEOUT_SECONDS = 5.0
_ACTIONS = frozenset({"allow", "warn", "review", "require-reapproval", "sandbox-required", "block"})
_PAYLOAD_KEYS = frozenset(
    {
        "action",
        "policy_action",
        "source",
        "signals",
        "summary",
        "risk_categories",
        "normalization_reason_code",
        "original_action",
        "approval_reuse_status",
        "approval_reuse_reason_code",
        "current_action",
        "saved_action",
        "pending_approval_reuse_decision",
        "approval_reuse_claim_disposition",
        "post_claim_revalidated",
        "post_claim_authority",
    }
)

_TEXT = (str,)
_OPTIONAL_TEXT = (str, type(None))
# Required fields (and accepted types) of each effect the resident may name.
_NEED_FIELDS: dict[str, dict[str, tuple[type, ...]]] = {
    "provider_choices": {},
    "provider_authority_hash": {},
    "grant_lookup": {"harness": _TEXT, "selector": _TEXT},
    "policy_lookup": {
        "harness": _TEXT,
        "artifact_id": _TEXT,
        "artifact_hash": _TEXT,
        "workspace": _OPTIONAL_TEXT,
        "publisher": _OPTIONAL_TEXT,
        "runtime_exact_match_context": _OPTIONAL_TEXT,
        "memory_command": _OPTIONAL_TEXT,
        "memory_artifact_type": _OPTIONAL_TEXT,
        "memory_artifact_name": _OPTIONAL_TEXT,
    },
    "reuse_diagnostic": {
        "harness": _TEXT,
        "artifact_id": _TEXT,
        "artifact_hash": _TEXT,
        "workspace": _OPTIONAL_TEXT,
        "publisher": _OPTIONAL_TEXT,
    },
    "claim": {"decision": (dict,)},
}

FreshAuthority = tuple["GuardConfig", "GuardArtifact", str, object]
FreshAuthorityProvider = Callable[[], FreshAuthority | None]


class NativeMcpToolPolicyError(ValueError):
    """The native owner could not supply a bound MCP tool-call decision."""

    def __init__(self, code: str = "unavailable") -> None:
        super().__init__(f"{_UNAVAILABLE}:{code}" if code else _UNAVAILABLE)
        self.code = code


def _rejected(guard_home: Path, code: str) -> NativeMcpToolPolicyError:
    """Count a reply that arrived but failed binding or validation as a resident failure.

    The shared transport records success once a reply parses, so a resident
    that keeps sending unusable replies would otherwise look healthy.
    """

    status = native_runtime_status()
    if status.identity is not None:
        native_record_resident_failure(status.identity.sha256, guard_home, reason=f"native_mcp_tool_policy_{code}")
    return NativeMcpToolPolicyError(code)


def _accepted(guard_home: Path) -> None:
    """Record resident success once a reply has passed binding and payload validation."""

    status = native_runtime_status()
    if status.identity is not None:
        native_record_resident_success(status.identity.sha256, guard_home)


@dataclass(frozen=True, slots=True)
class NativeToolPolicyResult:
    """Rust's decision DTO plus the authority objects Python supplied.

    ``proxy`` is the resident's saved-allow gate and route verdict for the
    decision when the caller supplied route inputs; it is ``None`` otherwise.
    """

    payload: Mapping[str, Any]
    authority: FreshAuthority | None
    proxy: Mapping[str, Any] | None = None


def _subject(
    store: GuardStore,
    config: GuardConfig,
    artifact: GuardArtifact,
    artifact_hash: str,
    arguments: object,
) -> dict[str, object]:
    from .legacy_extension_input import build_extension_input
    from .legacy_tool_calls import _tool_call_configuration

    return {
        "config": json_safe_copy(_tool_call_configuration(config)),
        "workspace": str(config.workspace) if config.workspace is not None else None,
        "artifact": json_safe_copy(
            {"name": artifact.name, "command": artifact.command, "metadata": dict(artifact.metadata)}
        ),
        "artifact_type": artifact.artifact_type,
        "artifact_id": artifact.artifact_id,
        "harness": artifact.harness,
        "publisher": artifact.publisher,
        "artifact_hash": artifact_hash,
        "arguments": _arguments_dto(arguments),
        "extension": build_extension_input(store, artifact),
    }


def _round_trip(
    guard_home: Path,
    *,
    subject: dict[str, object],
    claim_saved_approval: bool,
    observations: list[dict[str, object]],
    proxy_input: Mapping[str, object] | None = None,
    lookup_input: Mapping[str, object] | None = None,
) -> dict[str, Any]:
    request: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": f"mcp-tool-policy-{uuid.uuid4().hex}",
        "claim_saved_approval": claim_saved_approval,
        "subject": subject,
        "observations": observations,
    }
    if proxy_input is not None:
        request["proxy"] = dict(proxy_input)
    if lookup_input is not None:
        request["lookup"] = dict(lookup_input)
    try:
        digest = "sha256:" + _canonical_request_sha256(request)
    except (TypeError, ValueError):
        raise NativeMcpToolPolicyError("request_invalid") from None
    response = _resident_request(
        operation=_OPERATION,
        request=request,
        guard_home=guard_home,
        timeout_seconds=_TIMEOUT_SECONDS,
        required_feature=NATIVE_MCP_TOOL_POLICY_FEATURE,
        response_schema=_RESULT_SCHEMA,
        max_request_bytes=_MAX_REQUEST_BYTES,
        record_success=False,
    )
    if response is None:
        raise NativeMcpToolPolicyError("transport")
    if (
        response.get("schema") != _RESULT_SCHEMA
        or response.get("request_id") != request["request_id"]
        or response.get("request_sha256") != digest
    ):
        raise _rejected(guard_home, "transport")
    status, code = response.get("status"), response.get("code")
    if status == "error":
        _accepted(guard_home)
        raise NativeMcpToolPolicyError(
            code.removeprefix("native_mcp_tool_policy_decide_")
            if isinstance(code, str) and _RESIDENT_CODE.fullmatch(code)
            else "transport"
        )
    if status not in {"ok", "need"} or code != status:
        raise _rejected(guard_home, "transport")
    return response


def _is_action(value: object) -> bool:
    return isinstance(value, str) and value in _ACTIONS


def _is_connector_setup(value: object) -> bool:
    """The server a non-recognition review names for one-time setup."""

    if not isinstance(value, dict) or set(value) != _CONNECTOR_SETUP_KEYS:
        return False
    identity = value["identity_hash"]
    return (
        value["reason_code"] == "connector_setup_required"
        and isinstance(identity, str)
        and _IDENTITY_HASH.fullmatch(identity) is not None
        and value["surface"] == "mcp"
        and (value["name"] is None or isinstance(value["name"], str))
        and value["queue_group_id"] == f"connector:{identity}"
    )


def _is_effect_class(value: object) -> bool:
    return isinstance(value, str) and len(value) <= 128 and _EFFECT_CLASS.fullmatch(value) is not None


def _is_non_recognition(payload: dict[str, Any]) -> bool:
    """Only a review that nothing but non-recognition caused may name a connector."""
    quiet = not (payload["signals"] or payload["risk_categories"] or payload["pending_approval_reuse_decision"])
    return (
        payload["action"] in {"allow", "warn", "review"}
        and payload["policy_action"] in {"allow", "warn", "review"}
        and quiet
        and payload["source"] in _NON_RECOGNITION_SOURCES
        and payload["approval_reuse_claim_disposition"] is None
        and not payload["post_claim_revalidated"]
    )


def _validated_decision(payload: object, *, proxy_requested: bool = False) -> dict[str, Any]:
    invalid = NativeMcpToolPolicyError("payload_invalid")
    if not isinstance(payload, dict) or set(payload) - _OPTIONAL_PAYLOAD_KEYS != _PAYLOAD_KEYS:
        raise invalid
    if "effect_class" in payload and not _is_effect_class(payload["effect_class"]):
        raise invalid
    if "connector_setup" in payload and not _is_connector_setup(payload["connector_setup"]):
        raise invalid
    proxy = payload.get("proxy")
    if ("proxy" in payload) is not proxy_requested or (
        proxy_requested
        and not (
            isinstance(proxy, dict) and isinstance(proxy.get("gate"), dict) and isinstance(proxy.get("route"), dict)
        )
    ):
        raise invalid
    optional_text = ("normalization_reason_code", "original_action", "approval_reuse_reason_code")
    if (
        not _is_action(payload["action"])
        or not _is_action(payload["policy_action"])
        or not isinstance(payload["source"], str)
        or not isinstance(payload["summary"], str)
        or not isinstance(payload["signals"], list)
        or not isinstance(payload["risk_categories"], list)
        or not all(isinstance(item, str) for item in (*payload["signals"], *payload["risk_categories"]))
        or any(payload[key] is not None and not isinstance(payload[key], str) for key in optional_text)
        or payload["approval_reuse_status"] not in (None, "accepted", "rejected", "not-applicable")
        or not all(payload[key] is None or _is_action(payload[key]) for key in ("current_action", "saved_action"))
        or not (
            payload["pending_approval_reuse_decision"] is None
            or isinstance(payload["pending_approval_reuse_decision"], dict)
        )
        or payload["approval_reuse_claim_disposition"] not in (None, "consumed", "retained")
        or not isinstance(payload["post_claim_revalidated"], bool)
        or payload["post_claim_authority"] not in (None, "fresh")
        or (payload["post_claim_authority"] == "fresh") is not payload["post_claim_revalidated"]
        or ("connector_setup" in payload and not _is_non_recognition(payload))
    ):
        raise invalid
    return payload


class _Effects:
    """Runs one named effect against the real store, in the correct scope."""

    def __init__(self, store: GuardStore) -> None:
        self.store = store
        self.stack = ExitStack()
        self.stack.enter_context(store.connection_scope())

    def close(self) -> None:
        # A fatal or I/O storage failure poisons the connection scope and is
        # re-raised here so storage recovery runs; it is never swallowed.
        self.stack.close()

    def run(self, need: Mapping[str, Any]) -> object:
        kind = need.get("kind")
        fields = _NEED_FIELDS.get(kind) if isinstance(kind, str) else None
        if fields is None:
            raise NativeMcpToolPolicyError("need_unknown")
        for key, types in fields.items():
            if key not in need or not isinstance(need[key], types):
                raise NativeMcpToolPolicyError("need_invalid")
        return getattr(self, f"_need_{kind}")(need)

    def _need_provider_choices(self, _need: Mapping[str, Any]) -> object:
        return json_safe_copy(dict(self.store.read_mcp_provider_choices()))

    def _need_provider_authority_hash(self, _need: Mapping[str, Any]) -> object:
        return {"hash": self.store.read_mcp_provider_authority_hash()}

    def _need_grant_lookup(self, need: Mapping[str, Any]) -> object:
        lookup = self.store.resolve_policy_decision_lookup(need["harness"], need["selector"], consume_one_shot=False)
        decision = lookup["decision"]
        return {"decision": None if decision is None else json_safe_copy(dict(decision))}

    def _need_policy_lookup(self, need: Mapping[str, Any]) -> object:
        lookup = self.store.resolve_policy_decision_lookup_with_memory_pattern(
            need["harness"],
            need["artifact_id"],
            artifact_hash=need["artifact_hash"],
            workspace=need["workspace"],
            publisher=need["publisher"],
            runtime_exact_match_context=need["runtime_exact_match_context"],
            memory_command=need["memory_command"],
            memory_artifact_type=need["memory_artifact_type"],
            memory_artifact_name=need["memory_artifact_name"],
        )
        decision = lookup["decision"]
        ignored = lookup["ignored_local_integrity"] is not None
        observed: dict[str, object] = {
            "decision": None if decision is None else json_safe_copy(dict(decision)),
            "ignored_local_integrity": ignored,
        }
        if decision is None and not ignored:
            # A miss is diagnosed in the same effect so Rust needs no second round.
            observed["reuse_diagnostic"] = self._need_reuse_diagnostic(need)
        return observed

    def _need_reuse_diagnostic(self, need: Mapping[str, Any]) -> object:
        return {
            "reason": self.store.approval_reuse_validation_reason(
                need["harness"],
                need["artifact_id"],
                need["artifact_hash"],
                need["workspace"],
                need["publisher"],
            )
        }

    def _need_claim(self, need: Mapping[str, Any]) -> object:
        try:
            claimed = self.store.claim_approval_reuse_decision(need["decision"])
        except Exception:
            # Rust decides an uncertain claim and it is never retried. A fatal
            # storage error still poisons the scope and surfaces from close().
            return {"outcome": "uncertain"}
        return {"outcome": "claimed" if claimed is True else "declined"}


def _lookup_input(store: GuardStore, subject: Mapping[str, object]) -> dict[str, object] | None:
    """Evidence for the resident's in-process saved-policy read, or ``None``.

    Any failure leaves the read to the ``policy_lookup`` effect, which raises the
    same error from the same place it always did.
    """
    try:
        return store.mcp_policy_lookup_input(workspace=cast("str | None", subject["workspace"]))
    except Exception:
        return None


def legacy_native_evaluate_tool_call(
    *,
    store: GuardStore,
    config: GuardConfig,
    artifact: GuardArtifact,
    artifact_hash: str,
    arguments: object,
    claim_saved_approval: bool,
    fresh_authority_provider: FreshAuthorityProvider | None,
    proxy_input: Mapping[str, object] | None = None,
) -> NativeToolPolicyResult:
    """Drive the resident op to a decision; raise ``NativeMcpToolPolicyError`` otherwise."""
    try:
        guard_home = _resolve_digest_home(getattr(store, "guard_home", None))
    except (OSError, RuntimeError, ValueError):
        raise NativeMcpToolPolicyError("home_unbound") from None
    if not ensure_resident_prerequisite(guard_home):
        raise NativeMcpToolPolicyError("home_unprovisioned")
    initial_authority: FreshAuthority = (config, artifact, artifact_hash, arguments)
    observations: list[dict[str, object]] = []
    authority: FreshAuthority | None = None
    # One connection serves the extension-authority read, the lookup evidence and every effect.
    effects = _Effects(store)
    try:
        subject = _subject(store, config, artifact, artifact_hash, arguments)
        lookup_input = _lookup_input(store, subject)
        for _ in range(_MAX_ROUNDS):
            reply = _round_trip(
                guard_home,
                subject=subject,
                claim_saved_approval=claim_saved_approval,
                observations=observations,
                proxy_input=proxy_input,
                lookup_input=lookup_input,
            )
            if reply["status"] == "ok":
                try:
                    payload = _validated_decision(reply.get("payload"), proxy_requested=proxy_input is not None)
                except NativeMcpToolPolicyError as error:
                    raise _rejected(guard_home, error.code) from None
                if payload["post_claim_authority"] == "fresh" and authority is None:
                    raise _rejected(guard_home, "payload_invalid")
                # One success record per decision, not per round: each record
                # re-reads runtime status.
                _accepted(guard_home)
                proxy = payload.pop("proxy", None)
                return NativeToolPolicyResult(payload, authority, proxy)
            need = reply.get("payload")
            if not isinstance(need, dict):
                raise _rejected(guard_home, "need_invalid")
            if need.get("kind") == "fresh_authority":
                # The claim is committed. Refresh authority without a storage
                # lease, then read policy again in a new scope.
                effects.close()
                home_token = bind_context_digest_home(getattr(store, "guard_home", None))
                try:
                    provided = _fresh_authority(initial_authority, fresh_authority_provider)
                finally:
                    reset_context_digest_home(home_token)
                result: object = {"status": "failed"}
                authority = initial_authority
                effects = _Effects(store)
                if provided is not None:
                    authority = provided
                    result = {"status": "provided", "subject": _subject(store, *provided)}
            else:
                result = effects.run(cast("Mapping[str, Any]", need))
            observations.append({"need": need, "result": result})
        raise NativeMcpToolPolicyError("round_limit")
    finally:
        effects.close()


def _fresh_authority(
    initial: FreshAuthority,
    provider: FreshAuthorityProvider | None,
) -> FreshAuthority | None:
    """The refreshed authority, or ``None`` when it cannot be produced."""
    from .legacy_tool_calls import build_tool_call_hash

    config, artifact, _artifact_hash, arguments = initial
    if provider is None:
        try:
            return (
                config,
                artifact,
                build_tool_call_hash(artifact, arguments, workspace=config.workspace or Path.cwd(), config=config),
                arguments,
            )
        except Exception:
            return None
    try:
        return provider()
    except Exception:
        return None


__all__ = [
    "NATIVE_MCP_TOOL_POLICY_FEATURE",
    "FreshAuthority",
    "FreshAuthorityProvider",
    "NativeMcpToolPolicyError",
    "NativeToolPolicyResult",
    "native_evaluate_tool_call",
]


# Historical test-driver names; no production import uses these aliases.
native_evaluate_tool_call = legacy_native_evaluate_tool_call
