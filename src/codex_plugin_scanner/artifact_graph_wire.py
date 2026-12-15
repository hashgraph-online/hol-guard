"""Project scanner objects into the bounded native artifact graph request."""

from __future__ import annotations

from itertools import chain
from pathlib import Path

from .models import PackageSummary, ScanResult


def _relative(raw: str | None, root: Path) -> str | None:
    # pathlib owns the platform's lexical path convention (not directory I/O).
    # The compositor receives only relative identity fragments, not a local root.
    if raw is None:
        return None
    try:
        return Path(raw).relative_to(root).as_posix()
    except ValueError:
        return None


def _package_wire(package: PackageSummary, root: Path) -> dict[str, object]:
    return {
        "ecosystem": package.ecosystem,
        "package_kind": package.package_kind,
        "manifest_relative": _relative(package.manifest_path or package.root_path, root),
        "root_relative": _relative(package.root_path, root),
        "marketplace_declared": package.marketplace_manifest_path is not None,
        "marketplace_relative": _relative(package.marketplace_manifest_path, root),
        "name": package.name,
        "version": package.version,
        "marketplace_entry_name": package.marketplace_entry_name,
        "components": package.components,
        "declared_capabilities": package.declared_capabilities,
        "dependencies": [{"ecosystem": item.ecosystem, "scopes": item.scopes} for item in package.dependencies],
        "dependencies_incomplete": package.dependencies_incomplete,
    }


def graph_input(result: ScanResult) -> dict[str, object]:
    root = Path(result.plugin_dir)
    child_packages = (package for child in result.plugin_results for package in child.packages)
    return {
        "artifact_kind": result.scope,
        "packages": [_package_wire(package, root) for package in chain(result.packages, child_packages)],
    }
