"""Marketplace validation, evaluated exclusively by the native scanner."""

from pathlib import Path

from ..models import CheckResult
from .marketplace_native import native_marketplace_checks


def run_marketplace_checks(plugin_dir: Path) -> tuple[CheckResult, ...]:
    return native_marketplace_checks(plugin_dir)
