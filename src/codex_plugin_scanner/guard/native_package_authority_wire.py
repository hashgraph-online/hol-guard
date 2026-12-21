"""Strict hydration of resident package-authority replies.

Transport and request binding remain in native_package_authority; the
resident remains the only policy authority. These adapters never fill in
missing settled verdict fields.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, cast, get_args

from .models import GuardAction, GuardArtifact

if TYPE_CHECKING:
    from .runtime.package_intent_common import PackageIntent


class NativePackageIntentUnavailableError(RuntimeError):
    """The resident gave no usable answer to a package intent parse."""


def _intent_from_response(response: dict[str, object] | None, *, require_answer: bool) -> PackageIntent | None:
    """Hydrate the intent a parse or extract answer carries.

    ``None`` is the resident's "no package intent" answer. With
    ``require_answer``, a missing or malformed answer raises instead.
    """
    from .runtime.package_intent_common import PackageIntent

    if response is None:
        if require_answer:
            raise NativePackageIntentUnavailableError("native_package_intent_unavailable")
        return None
    payload = response.get("payload")
    if not isinstance(payload, dict):
        # An explicit null is the resident's no-intent answer; an omitted field is not.
        if require_answer and (payload is not None or "payload" not in response):
            raise NativePackageIntentUnavailableError("native_package_intent_malformed")
        return None
    runtime_private_metadata = response.get("runtime_private_metadata")
    if not isinstance(runtime_private_metadata, Mapping):
        raise ValueError("native package intent missing private metadata")
    return PackageIntent.from_dict(payload, runtime_private_metadata=runtime_private_metadata)


def _bound_intent_from_response(
    response: dict[str, object], request: dict[str, object]
) -> PackageIntent | None:
    """Validate the entire required intent answer before recording transport success."""
    from .native_context import _canonical_request_sha256

    try:
        intent = _intent_from_response(response, require_answer=True)
        # The Rust request type omits absent optionals when hashing.
        request_sha256 = "sha256:" + _canonical_request_sha256(
            {key: value for key, value in request.items() if value is not None}
        )
    except (TypeError, ValueError) as error:
        raise NativePackageIntentUnavailableError("native_package_intent_malformed") from error
    if response.get("request_id") != request["request_id"] or response.get("request_sha256") != request_sha256:
        raise NativePackageIntentUnavailableError("native_package_intent_unbound")
    return intent


class NativePackageArtifactUnavailableError(RuntimeError):
    """The resident gave no usable name for a package request review."""


# Every field of the artifact wire. A request artifact never carries a command,
# args, a url, a transport or a publisher, but they are sent as their empty
# forms and must still be present: a reply that quietly grew or lost a field is
# a malformed reply, not an artifact missing a field nobody checked.
_ARTIFACT_WIRE_FIELDS = frozenset(
    {
        "artifact_id",
        "name",
        "harness",
        "artifact_type",
        "source_scope",
        "config_path",
        "command",
        "args",
        "url",
        "transport",
        "publisher",
        "metadata",
        "runtime_private_metadata",
    }
)


def _artifact_from_wire(payload: object) -> GuardArtifact:
    """Rebuild the artifact the resident named, or raise.

    A malformed reply is never read as "no review to name": the caller asked
    because it holds a package request, and an artifact it cannot rebuild
    leaves that request unnamed.
    """

    if not isinstance(payload, Mapping) or set(payload) != _ARTIFACT_WIRE_FIELDS:
        raise NativePackageArtifactUnavailableError("native_package_artifact_malformed")
    metadata = payload["metadata"]
    runtime_private_metadata = payload["runtime_private_metadata"]
    if not isinstance(metadata, Mapping) or not isinstance(runtime_private_metadata, Mapping):
        raise NativePackageArtifactUnavailableError("native_package_artifact_malformed")
    text_fields = ("artifact_id", "name", "harness", "artifact_type", "source_scope", "config_path")
    if any(not isinstance(payload[key], str) for key in text_fields):
        raise NativePackageArtifactUnavailableError("native_package_artifact_malformed")
    # A request artifact launches nothing. A filled launch field is drift, and
    # the model would otherwise drop it for its default without a trace.
    if payload["args"] != [] or any(payload[key] is not None for key in ("command", "url", "transport", "publisher")):
        raise NativePackageArtifactUnavailableError("native_package_artifact_malformed")
    return GuardArtifact(
        artifact_id=str(payload["artifact_id"]),
        name=str(payload["name"]),
        harness=str(payload["harness"]),
        artifact_type=str(payload["artifact_type"]),
        source_scope=str(payload["source_scope"]),
        config_path=str(payload["config_path"]),
        metadata=dict(metadata),
        runtime_private_metadata=dict(runtime_private_metadata),
    )


class NativePackageEvaluationViewUnavailableError(RuntimeError):
    """The resident gave no usable view of a stored package evaluation."""


def _view_malformed() -> NativePackageEvaluationViewUnavailableError:
    return NativePackageEvaluationViewUnavailableError("native_package_evaluation_view_malformed")


# Every field of the view wire. The caller reads this reply as a settled
# evaluation, so a field missing here is not a field to default: filling one in
# would put a second answer beside the resident's, which is the duplication
# this route exists to remove.
_EVALUATION_VIEW_WIRE_FIELDS = frozenset(
    {
        "decision",
        "policy_action",
        "enforcement",
        "entitlement_state",
        "cache_status",
        "package_intent_hash",
        "policy_version",
        "bundle_version",
        "workspace_fingerprint",
        "reasons",
        "packages",
        "matched_rule_id",
        "exception_id",
        "risk_summary",
        "record_monitor_evidence",
        "refresh_required",
        "evidence_ids",
        "external_archive_source_hashes",
        "user_copy",
    }
)

_EVALUATION_VIEW_USER_COPY_FIELDS = frozenset({"title", "summary", "next_step", "dashboard_url", "harness_message"})

_EVALUATION_VIEW_TEXT_FIELDS = (
    "decision",
    "policy_action",
    "enforcement",
    "entitlement_state",
    "cache_status",
    "package_intent_hash",
    "policy_version",
    "risk_summary",
)


def _view_optional_text(value: object) -> str | None:
    if value is None or isinstance(value, str):
        return value
    raise _view_malformed()


def _view_text_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise _view_malformed()
    return tuple(value)


def _view_row_tuple(value: object) -> tuple[dict[str, object], ...]:
    if not isinstance(value, list) or any(not isinstance(item, Mapping) for item in value):
        raise _view_malformed()
    return tuple(dict(item) for item in value)


def _evaluation_from_view(payload: object) -> Any:
    """Rebuild the typed shape from the resident's view, or raise.

    Local import keeps the module importable without the eval dep.
    """

    from .runtime.package_request_evaluation import PackageRequestEvaluation, SupplyChainUserCopy

    if not isinstance(payload, Mapping) or set(payload) != _EVALUATION_VIEW_WIRE_FIELDS:
        raise _view_malformed()
    user_copy = payload["user_copy"]
    if not isinstance(user_copy, Mapping) or set(user_copy) != _EVALUATION_VIEW_USER_COPY_FIELDS:
        raise _view_malformed()
    if any(not isinstance(payload[key], str) for key in _EVALUATION_VIEW_TEXT_FIELDS):
        raise _view_malformed()
    if any(not isinstance(payload[key], bool) for key in ("record_monitor_evidence", "refresh_required")):
        raise _view_malformed()
    if any(not isinstance(user_copy[key], str) for key in ("title", "summary", "harness_message")):
        raise _view_malformed()
    policy_action = payload["policy_action"]
    # The resident already settled the action; a value outside the lattice means
    # this is not the view it decided, so the reply is refused rather than read.
    if policy_action not in get_args(GuardAction):
        raise _view_malformed()
    return PackageRequestEvaluation(
        decision=str(payload["decision"]),
        policy_action=cast(GuardAction, policy_action),
        enforcement=str(payload["enforcement"]),
        entitlement_state=str(payload["entitlement_state"]),
        cache_status=str(payload["cache_status"]),
        package_intent_hash=str(payload["package_intent_hash"]),
        policy_version=str(payload["policy_version"]),
        bundle_version=_view_optional_text(payload["bundle_version"]),
        workspace_fingerprint=_view_optional_text(payload["workspace_fingerprint"]),
        reasons=_view_row_tuple(payload["reasons"]),
        packages=_view_row_tuple(payload["packages"]),
        risk_summary=str(payload["risk_summary"]),
        user_copy=SupplyChainUserCopy(
            title=str(user_copy["title"]),
            summary=str(user_copy["summary"]),
            next_step=_view_optional_text(user_copy["next_step"]),
            dashboard_url=_view_optional_text(user_copy["dashboard_url"]),
            harness_message=str(user_copy["harness_message"]),
        ),
        matched_rule_id=_view_optional_text(payload["matched_rule_id"]),
        exception_id=_view_optional_text(payload["exception_id"]),
        refresh_required=bool(payload["refresh_required"]),
        record_monitor_evidence=bool(payload["record_monitor_evidence"]),
        evidence_ids=_view_text_tuple(payload["evidence_ids"]),
        external_archive_source_hashes=_view_text_tuple(payload["external_archive_source_hashes"]),
    )
