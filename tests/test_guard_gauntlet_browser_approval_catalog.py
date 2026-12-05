"""Catalog and policy contracts for browser approval-retry fixtures."""

from __future__ import annotations

import re
import sys

from ci.gauntlet.approval_retry import CATALOG as APPROVAL_RETRY_CATALOG
from ci.gauntlet.browser_driver_server import page_for_url
from ci.gauntlet.browser_relay import write_relay_link_config
from ci.gauntlet.catalog import load_catalog

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib


def test_browser_cases_that_count_opened_visits_name_a_fixture_page() -> None:
    """An Always allow case counts visits that open, so its URL must be a page the fixture serves."""
    scenarios = {scenario.id: scenario for scenario in load_catalog(APPROVAL_RETRY_CATALOG)}
    for case_id in ("browser-approval-always-exact", "browser-approval-danger-always-exact"):
        urls = re.findall(r"https?://\S+", scenarios[case_id].prompt)
        assert urls, case_id
        for url in urls:
            assert page_for_url(url) is not None, (case_id, url)


def test_relayed_browser_link_case_keeps_its_browser_call_reviewed(tmp_path) -> None:
    """The relayed-link case needs a held call on every harness, so it raises the browser review floor."""
    policy = write_relay_link_config(tmp_path)
    config = tomllib.loads((tmp_path / "config.toml").read_text(encoding="utf-8"))
    assert config["blocked_request_mode"] == "ask"
    assert config["risk_actions"]["mcp_dangerous_tool"] == "review"
    assert policy == {"blocked_request_mode": "ask", "mcp_dangerous_tool": "review"}
