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


@pytest.mark.parametrize("suffix", [".py", ".pyw"])
def test_function_and_lambda_observations_use_canonical_ids(suffix: str) -> None:
    content = (
        "import os\n"
        "def read_value():\n    return os.getenv('SYNTHETIC_TOKEN')\n"
        "read_value()\n"
        "reader = lambda: os.getenv('SYNTHETIC_TOKEN')\nreader()\n"
    )
    result = receipt(Path("fixture" + suffix), content)
    assert result["python_state"] == "parsed"
    assert result["python_lines"] == [3, 5]
    assert not result["python_incomplete"]


def test_chained_subscript_observations_preserve_the_inner_read() -> None:
    content = "import os\n" + "os.getenv('SYNTHETIC_TOKEN')" + "[0]" * 700 + "\n"
    result = receipt(Path("fixture.py"), content)
    assert result["python_lines"] == [2]
    assert not result["python_incomplete"]


def test_nested_functions_do_not_repeat_long_unicode_names_on_the_wire() -> None:
    names = [f"值{index}_" + "字" * 900 for index in range(100)]
    header = "".join(" " * depth + f"def f{depth}():\n" for depth in range(75))
    uses = " " * 75 + "(" + ",".join(names) + ")\n"
    content = "import os\n" + header + uses + "os.getenv('SYNTHETIC_TOKEN')\n"
    assert len(content) < 128 * 1024
    wire = security_wire.request_for_file(Path("fixture.py"), content, declared=False)
    assert wire is not None
    assert len(wire) < 2 * 1024 * 1024
    result = receipt(Path("fixture.py"), content)
    assert result["python_lines"] == [78]
    assert result["python_state"] == "parsed"
    assert not result["python_incomplete"]


def test_arena_only_accepts_string_object_keys() -> None:
    with pytest.raises(ValueError, match="Non-string parser observation key"):
        python_facts.pack_facts({1: "first", "1": "second"})


def test_long_elif_chain_preserves_later_credential_read() -> None:
    content = "import os\nif x: pass\n" + "elif x: pass\n" * 1000 + "os.getenv('SYNTHETIC_TOKEN')\n"
    result = receipt(Path("fixture.py"), content)
    assert result["python_lines"] == [1003]
    assert not result["python_incomplete"]


@pytest.mark.parametrize("depth,long_names", [(200, False), (200, True), (1000, False)])
def test_nested_lambda_observations_use_shared_membership(depth: int, long_names: bool) -> None:
    names = (
        [f"值{index}_" + "字" * 900 for index in range(100)]
        if long_names
        else [chr(0x4E00 + index) for index in range(2000)]
    )
    content = "import os\nf=" + "lambda: " * depth + "(" + ",".join(names) + ")\nos.getenv('SYNTHETIC_TOKEN')\n"
    # CPython releases differ in accepted parser depth. Keep the coverage
    # assertion for the actual parser observations, never synthesize a parse.
    state = python_facts.collect(content)["state"]
    if state == "parse_or_fact_limit":
        result = receipt(Path("fixture.py"), content)
        assert result["python_state"] == state and result["python_incomplete"]
        return
    assert state == "parsed"
    wire = security_wire.request_for_file(Path("fixture.py"), content, declared=False)
    assert wire is not None and len(wire) < 2 * 1024 * 1024
    result = receipt(Path("fixture.py"), content)
    assert result["python_lines"] == [3]
    assert not result["python_incomplete"]


@pytest.mark.parametrize(
    "value", [{}, {"functions": None}, {"functions": {"1": None}}, {"functions": {"1": {"used": []}}}]
)
def test_invalid_function_observations_raise_value_error(value: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="Invalid parser observation functions"):
        python_facts.pack_facts(value)


def test_long_conditional_observations_share_branch_tails() -> None:
    content = "import os\nif x: pass\n" + "elif x: pass\n" * 4000 + "os.getenv('SYNTHETIC_TOKEN')\n"
    result = receipt(Path("fixture.py"), content)
    if python_facts.collect(content)["state"] == "parse_or_fact_limit":
        assert result["python_state"] == "parse_or_fact_limit" and result["python_incomplete"]
    else:
        assert result["python_lines"] == [4003]
        assert not result["python_incomplete"]


def test_long_conditional_chain_with_live_literal_bindings() -> None:
    bindings = "".join(f"v{index}='PUBLIC_FLAG'\n" for index in range(1200))
    content = (
        "import os\n" + bindings + "if flag: pass\n" + "elif flag: pass\n" * 2400 + "os.getenv('SYNTHETIC_TOKEN')\n"
    )
    assert len(content) < 128 * 1024
    result = receipt(Path("fixture.py"), content)
    if python_facts.collect(content)["state"] == "parse_or_fact_limit":
        assert result["python_state"] == "parse_or_fact_limit" and result["python_incomplete"]
    else:
        assert result["python_lines"] == [3603]
        assert not result["python_incomplete"]


def test_parser_packing_allocation_failure_is_not_a_clean_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_value):
        raise MemoryError

    monkeypatch.setattr(security_wire, "pack_facts", fail)
    with pytest.raises(security_wire.SecurityProjectionError, match="allocation failed"):
        security_wire.request_for_file(Path("fixture.py"), "import os\nos.getenv('SYNTHETIC_TOKEN')", declared=False)
