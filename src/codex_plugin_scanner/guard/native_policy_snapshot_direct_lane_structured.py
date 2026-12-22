"""Transport the Rust composer's managed-policy view in the direct-lane binding."""

from __future__ import annotations

from collections.abc import Mapping

STRUCTURED_OUTPUT_BINDING_KEY = "structured_output_config"


def with_structured_output_view(
    binding: Mapping[str, object] | None,
    *,
    view: Mapping[str, object] | None,
) -> dict[str, object] | None:
    """Add the managed-policy view."""

    if binding is None:
        return None
    bound = dict(binding)
    if view is not None:
        bound[STRUCTURED_OUTPUT_BINDING_KEY] = dict(view)
    return bound


def bound_structured_output_view(binding: object) -> dict[str, object] | None:
    """The view an ACKed binding carries, for the reconcile recheck."""

    if not isinstance(binding, Mapping):
        return None
    view = binding.get(STRUCTURED_OUTPUT_BINDING_KEY)
    return dict(view) if isinstance(view, Mapping) else None
