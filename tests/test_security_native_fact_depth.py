from pathlib import Path

import pytest
from codex_plugin_scanner.checks import python_facts, security_wire

from tests.native_security_scan_support import receipt

pytestmark = pytest.mark.usefixtures("native_hook_force")


def test_deep_valid_python_retains_native_finding():
    path = Path("synthetic.py")
    content = "import os\n" + "not " * 75 + "os.getenv('SYNTHETIC_TOKEN')\n"
    assert python_facts.collect(content)["state"] == "parsed"
    assert receipt(path, content)["python_lines"] == [2]


def test_invalid_syntax_still_has_explicit_historical_parse_status():
    path = Path("synthetic.py")
    content = "import os\ngetenv(\n"
    assert python_facts.collect(content)["state"] == "parse_or_fact_limit"
    assert security_wire.request_for_file(path, content, declared=False) is not None
    assert receipt(path, content)["python_incomplete"]


def test_bounded_fact_budget_is_explicit_failure(monkeypatch):
    def limit(self):
        raise python_facts.FactLimitError("fixture")

    monkeypatch.setattr(python_facts.ParserFacts, "spend", limit)
    content = "import os\nos.getenv('SYNTHETIC_TOKEN')\n"
    assert python_facts.collect(content)["state"] == "native_fact_limit"
    with pytest.raises(security_wire.SecurityProjectionError):
        security_wire.request_for_file(Path("synthetic.py"), content, declared=False)


def test_ast_without_try_star_support_still_normalizes_ordinary_try(monkeypatch):
    monkeypatch.delattr(python_facts.ast, "TryStar", raising=False)
    source = "import os\ntry:\n    os.getenv('FIXTURE_TOKEN')\nexcept Exception:\n    pass\n"
    assert python_facts.collect(source)["state"] == "parsed"


def test_native_lexer_spans_are_not_supplied_from_host():
    import json

    wire = security_wire.request_for_file(Path("fixture.ts"), 'const label = "";', declared=False)
    assert wire is not None
    facts = json.loads(wire)
    assert "lexical_text_spans" not in facts and "tsx_code_limit" not in facts
