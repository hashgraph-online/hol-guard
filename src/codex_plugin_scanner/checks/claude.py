"""Claude ecosystem checks, evaluated exclusively by the native scanner."""

from __future__ import annotations

from ..ecosystems.types import NormalizedPackage
from ..models import CheckResult
from .claude_native import native_claude_checks


def run_claude_checks(package: NormalizedPackage, *, include_components: bool = True) -> tuple[CheckResult, ...]:
    return native_claude_checks([package], include_components=include_components, shared=False)


def run_shared_claude_checks(packages: list[NormalizedPackage]) -> tuple[CheckResult, ...]:
    return native_claude_checks(packages, include_components=True, shared=True)
