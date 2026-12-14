"""Require matching manifest check rows through the isolated installed scanner."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.models import ScanOptions, ScanResult

from codex_plugin_scanner.checks import manifest, manifest_native
from codex_plugin_scanner.scanner import scan_plugin


def _stable(result: ScanResult) -> ScanResult:
    trust = result.trust_report
    return replace(result, timestamp="", trust_report=replace(trust, computed_at="") if trust else None)


def main() -> None:
    assert sys.flags.isolated and sys.prefix != sys.base_prefix
    assert "HOL_GUARD_NATIVE_BINARY" not in os.environ
    assert Path(manifest_native.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    assert runtime_offers("native-scanner-manifest-validation-v1")
    options = ScanOptions(ecosystem="codex", cisco_skill_scan="off", cisco_mcp_scan="off")
    observed = manifest_native.native_manifest_checks
    with tempfile.TemporaryDirectory(prefix="installed-scanner-manifest-") as directory:
        root = Path(directory)
        (root / ".codex-plugin").mkdir()
        (root / ".codex-plugin/plugin.json").write_text(
            json.dumps(
                {
                    "name": "sample-weather-catalog",
                    "version": "\u0661.\u0662.\u0663",
                    "description": "Public catalog fixture",
                    "skills": "./skills",
                    "interface": {"displayName": "Catalog", "screenshots": ["missing.svg", None]},
                },
            ),
            encoding="utf-8",
        )
        with patch.object(manifest_native, "native_manifest_checks", return_value=None):
            reference = _stable(scan_plugin(root, options))
        with (
            patch.object(manifest, "run_manifest_checks", side_effect=AssertionError("legacy checks used")),
            patch.object(manifest_native, "native_manifest_checks", wraps=observed) as native,
        ):
            assert _stable(scan_plugin(root, options)) == reference
            native.assert_called_once_with(root)


if __name__ == "__main__":
    main()
