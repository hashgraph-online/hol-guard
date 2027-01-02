"""Selected native scanner owns large files and parser facts without Python replay."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from codex_plugin_scanner.checks import python_facts, security_wire
from tests.native_security_scan_support import receipt

pytestmark = pytest.mark.usefixtures("native_hook_force")


def test_large_file_uses_the_dedicated_contained_scanner_frame() -> None:
    # The decoded file occupies the full existing source budget. Its base64
    # wire is larger than the general isolated launch control-frame limit.
    marker = '\npassword="synthetic-unlisted-value"\n'
    content = "a" * (16 * 1024 * 1024 - len(marker)) + marker
    result = receipt(Path("fixture.txt"), content)
    assert result["literal"] == 2
    assert not result["literal_budget"]
    assert not result["runtime_budget"]


@pytest.mark.parametrize(
    ("source", "expected_line"),
    [
        ("import os\n" + "not " * 75 + "os.getenv('SYNTHETIC_TOKEN')\n", 2),
        ("import os\n" + "x+" * 1400 + "os.getenv('SYNTHETIC_TOKEN')\n", 2),
        ("import os\n" + "x=(a,b,c)\n" * 13000 + "os.getenv('SYNTHETIC_TOKEN')\n", 13002),
    ],
    ids=("deep-unary", "deep-addition", "dense-assignments"),
)
def test_deep_and_dense_python_facts_remain_complete(source: str, expected_line: int) -> None:
    result = receipt(Path("fixture.py"), source)
    assert result["python_lines"] == [expected_line]
    assert result["python_state"] == "parsed"
    assert not result["python_incomplete"]


def test_native_fact_budget_failure_cannot_be_reported_as_a_clean_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    def limit(_self):
        raise python_facts.FactLimitError("fixture")

    monkeypatch.setattr(python_facts.ParserFacts, "spend", limit)
    with pytest.raises(security_wire.SecurityProjectionError):
        security_wire.request_for_file(Path("fixture.py"), "import os\nos.getenv('TOKEN')\n", declared=False)


def test_host_does_not_supply_lexical_suppression_spans() -> None:
    wire = security_wire.request_for_file(Path("config.ts"), 'const token = "x";', declared=False)
    assert wire is not None
    request = json.loads(wire)
    assert "lexical_text_spans" not in request
    assert "tsx_code_limit" not in request


def test_parser_fact_surrogates_preserve_distinct_literals() -> None:
    # The source bytes are ordinary UTF-8; the Python parser can nevertheless
    # produce lone surrogate literal values. Preserve their equality and length.
    source = "import os\nx='TOKEN\\ud800'\ny='TOKEN\\ud801'\nos.getenv(x)\nos.getenv(y)\n"
    result = receipt(Path("fixture.py"), source)
    assert not result["python_incomplete"]
    assert result["python_state"] == "parsed"
    assert result["python_lines"] == []
