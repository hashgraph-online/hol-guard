from pathlib import Path

from codex_plugin_scanner.checks import python_facts, security_wire
from codex_plugin_scanner.checks.security_python_reads import python_credential_reads


def test_deep_valid_python_retains_historical_scanner_before_dispatch():
    path = Path("synthetic.py")
    content = "import os\n" + "not " * 75 + "os.getenv('SYNTHETIC_TOKEN')\n"
    assert python_facts.collect(content)["state"] == "parsed"
    assert security_wire.request_for_file(path, content, declared=False) is None
    assert any(row.rule_id == "RUNTIME_CREDENTIAL_ACCESS" for row in python_credential_reads(path, content))


def test_invalid_syntax_still_has_explicit_historical_parse_status():
    path = Path("synthetic.py")
    content = "import os\ngetenv(\n"
    assert python_facts.collect(content)["state"] == "parse_or_fact_limit"
    assert security_wire.request_for_file(path, content, declared=False) is not None
    assert any(row.rule_id == "PYTHON_CREDENTIAL_READ_COVERAGE_LIMIT" for row in python_credential_reads(path, content))


def test_bounded_fact_budget_is_positive_compatibility_not_parse_failure(monkeypatch):
    def limit(self):
        raise python_facts.FactLimitError("fixture")

    monkeypatch.setattr(python_facts.ParserFacts, "spend", limit)
    content = "import os\nos.getenv('SYNTHETIC_TOKEN')\n"
    assert python_facts.collect(content)["state"] == "native_fact_limit"
    assert security_wire.request_for_file(Path("synthetic.py"), content, declared=False) is None


def test_ast_without_try_star_support_still_normalizes_ordinary_try(monkeypatch):
    monkeypatch.delattr(python_facts.ast, "TryStar", raising=False)
    source = "import os\ntry:\n    os.getenv('FIXTURE_TOKEN')\nexcept Exception:\n    pass\n"
    assert python_facts.collect(source)["state"] == "parsed"


def test_native_shape_caps_select_compatibility_before_dispatch(monkeypatch):
    monkeypatch.setattr(security_wire, "script_text_spans", lambda _: [(0, 0)] * 65_537)
    assert security_wire.request_for_file(Path("fixture.ts"), 'const label = "";', declared=False) is None
    monkeypatch.setattr(security_wire, "workflow_shell_sources", lambda *_: [object()] * 4097)
    assert security_wire.request_for_file(Path("fixture.yml"), "safe fixture", declared=False) is None
