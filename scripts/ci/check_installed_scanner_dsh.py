"""Require matching DSH validation through the isolated installed scanner."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from codex_plugin_scanner import deepseek_harness_native, deepseek_harness_support
from codex_plugin_scanner.cli import main as scanner_main
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.models import ScanOptions, ScanResult
from codex_plugin_scanner.scanner import scan_plugin
from codex_plugin_scanner.verification import verify_plugin


def _stable(result: ScanResult) -> ScanResult:
    trust = result.trust_report
    return replace(result, timestamp="", trust_report=replace(trust, computed_at="") if trust else None)


def main() -> None:
    assert sys.flags.isolated and sys.prefix != sys.base_prefix
    assert "HOL_GUARD_NATIVE_BINARY" not in os.environ
    assert Path(deepseek_harness_native.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    assert runtime_offers("native-scanner-dsh-validation-v1")
    options = ScanOptions(ecosystem="deepseek-harness", cisco_skill_scan="off", cisco_mcp_scan="off")
    with tempfile.TemporaryDirectory(prefix="installed-scanner-dsh-") as directory:
        root = Path(directory)
        (root / "package.json").write_text(
            json.dumps(
                {
                    "name": "sample-cordis-catalog",
                    "version": "1\u0662.2.3-preview.5",
                    "description": "Public catalog fixture",
                    "dsh": {"bundle": {"patch": "patch.yml"}},
                    # Preserve declaration order for nonpreferred export conditions.
                    "exports": {"z": "index.js", "a": "other.js"},
                }
            ),
            encoding="utf-8",
        )
        (root / "patch.yml").write_text("fixture: harmless\n", encoding="utf-8")
        (root / "other.js").write_text("export const name = 'not selected'\n", encoding="utf-8")
        for source, passes in (
            ("export { handler as apply };", True),
            ("/* export function apply() {} */", False),
        ):
            (root / "index.js").write_text(source, encoding="utf-8")
            with patch.object(deepseek_harness_native, "native_validation", return_value=None):
                reference_scan = _stable(scan_plugin(root, options))
                reference_verify = verify_plugin(root, online=False)
            assert reference_verify.verify_pass is passes
            with patch.object(
                deepseek_harness_support,
                "_validate_dsh_package_compat",
                side_effect=AssertionError("legacy DSH validator used"),
            ):
                assert _stable(scan_plugin(root, options)) == reference_scan
                assert verify_plugin(root, online=False) == reference_verify

        def unavailable(_feature: str, _command: str, request: Callable[[], str], **_kwargs: object) -> None:
            request()
            return None

        with (
            patch.object(deepseek_harness_native, "runtime_answer", unavailable),
            patch.object(
                deepseek_harness_support,
                "_validate_dsh_package_compat",
                side_effect=AssertionError("legacy DSH validator used after selection"),
            ),
        ):
            scan = scan_plugin(root, options)
            categories = {category.name: category.checks for category in scan.categories}
            checks = categories["DeepSeek Harness Plugin"]
            assert len(checks) == 4
            assert all(not check.completed and not check.passed and check.points == 0 for check in checks)
            assert {"Security", "Operational Security", "Code Quality"} <= categories.keys()
            verify = verify_plugin(root, online=False)
            assert not verify.verify_pass and len(verify.cases) == 4
            assert all(not case.passed and case.classification == "unavailable" for case in verify.cases)

            # A scan-only gate cannot publish a high partial score even when
            # severity and score policies would otherwise permit it.
            output = root / "must-not-write.json"
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                assert (
                    scanner_main(
                        [
                            "scan",
                            str(root),
                            "--ecosystem",
                            "deepseek-harness",
                            "--format",
                            "json",
                            "--output",
                            str(output),
                            "--min-score",
                            "0",
                            "--fail-on-severity",
                            "none",
                            "--cisco-skill-scan",
                            "off",
                            "--cisco-mcp-scan",
                            "off",
                        ]
                    )
                    == 2
                )
            assert not output.exists()
            assert "Native DeepSeek Harness validation unavailable" in stderr.getvalue()
            assert '"score":' not in stdout.getvalue()


if __name__ == "__main__":
    main()
