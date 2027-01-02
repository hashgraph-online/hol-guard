"""Native slices preserve historical scanner outcomes across frame boundaries."""

from dataclasses import replace

import pytest
from codex_plugin_scanner.checks import (
    claude,
    claude_chunked,
    claude_native,
    gemini,
    gemini_chunked,
    marketplace,
    marketplace_native,
)
from tests import scanner_claude_historical, scanner_gemini_historical, scanner_marketplace_historical
from tests.scanner_claude_category_fixtures import cases
from tests.test_gemini_category_native import _package

pytestmark = pytest.mark.usefixtures("native_hook_force")


def test_claude_single_and_shared_slices(tmp_path, monkeypatch):
    package = cases(tmp_path)[0][0][0]
    package = replace(
        package,
        raw_manifest={
            "name": "synthetic",
            "paths": [{"path": "bad" if n % 73 == 0 else "./valid"} for n in range(2101)],
        },
    )
    monkeypatch.setattr(claude_native, "_FACTS", 64)
    monkeypatch.setattr(claude_chunked, "_FACTS", 64)
    assert claude.run_claude_checks(package) == scanner_claude_historical._legacy_run_claude_checks(package)
    group = [package, replace(package, raw_manifest={"name": "other"})]
    assert claude.run_shared_claude_checks(group) == scanner_claude_historical._legacy_run_shared_claude_checks(group)


def test_gemini_sliced_receipts(tmp_path, monkeypatch):
    package = _package(tmp_path)
    from codex_plugin_scanner.checks import gemini as module

    monkeypatch.setattr(
        module,
        "run_paged_category",
        lambda category, facts, slots, contracts: gemini_chunked.project_chunked(facts, slots, contracts),
    )
    monkeypatch.setattr(gemini_chunked, "_ROWS", 1)
    assert gemini.run_gemini_checks(package) == scanner_gemini_historical._legacy_gemini_checks(package)


def test_marketplace_sliced_receipts(tmp_path, monkeypatch):
    import json

    data = {
        "name": "synthetic",
        "plugins": [{"source": {"source": "local", "path": "../bad"}, "policy": {}} for _ in range(1029)],
    }
    (tmp_path / "marketplace.json").write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(marketplace_native, "_MAX_ROWS", 16)
    assert marketplace.run_marketplace_checks(
        tmp_path
    ) == scanner_marketplace_historical._legacy_run_marketplace_checks(tmp_path)
