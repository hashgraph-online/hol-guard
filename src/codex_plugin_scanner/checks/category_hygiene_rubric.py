"""Shared label slots for the Codex hygiene rubrics."""


def label_slot(labels: dict[str, int], label: str | None) -> int | None:
    """Assign an opaque slot, preserving first observation order and absent labels."""
    return None if label is None else labels.setdefault(label, len(labels))
