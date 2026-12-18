"""Send offline listing metadata only to a verified bundled runtime."""

from __future__ import annotations

from collections.abc import Mapping

from .errors import BuilderError
from .models import Metadata
from .offline_authoring_native import OfflineAuthoringOperation, offline_authoring_answer

_FEATURE = "extension-listing-metadata-v1"
_FAILURE = "The verified native listing helper did not return a usable response."
_LISTING = OfflineAuthoringOperation(
    feature=_FEATURE,
    command="listing-metadata",
    request_bytes=64 * 1024,
    reply_bytes=64 * 1024,
    failure_code="listing_native",
    failure_message=_FAILURE,
    limit_code="listing_limit",
    limit_message="Listing exceeds its byte budget.",
)


def _listing_answer(request: Mapping[str, object]) -> dict[str, object] | None:
    return offline_authoring_answer(_LISTING, lambda: request)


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
