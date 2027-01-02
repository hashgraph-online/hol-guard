"""Native ecosystem auto-detection and wrapper classification."""

from __future__ import annotations

from pathlib import Path

from .native_projection import codex_wrapper_kind as codex_wrapper_kind
from .native_projection import detect_all
from .types import Ecosystem, PackageCandidate


def detect_packages(root: Path, ecosystem: Ecosystem | None = None) -> list[PackageCandidate]:
    """Detect and deduplicate package candidates with the native scanner."""
    return detect_all(root, ecosystem)
