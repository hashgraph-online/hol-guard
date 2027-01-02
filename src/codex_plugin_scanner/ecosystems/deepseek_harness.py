"""DeepSeek Harness (DSH/Cordis) ecosystem adapter."""

from __future__ import annotations

from pathlib import Path

from .native_projection import detect_adapter, parse_adapter
from .types import Ecosystem, NormalizedPackage, PackageCandidate


def bundle_patches(value: object) -> tuple[str, ...]:
    """Keep patch order and reject the entire declaration if any entry is malformed."""
    entries = value if isinstance(value, list) else [value]
    paths: list[str] = []
    for item in entries:
        if not isinstance(item, str) or not item.strip() or "\x00" in item:
            return ()
        paths.append(item)
    return tuple(paths)


class DeepSeekHarnessAdapter:
    """Adapter for native DeepSeek Harness packages declared with ``package.json.dsh``."""

    ecosystem_id = Ecosystem.DEEPSEEK_HARNESS

    def detect(self, root: Path) -> list[PackageCandidate]:
        return detect_adapter(root, self.ecosystem_id)

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        return parse_adapter(candidate)
