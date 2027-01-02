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


@pytest.mark.parametrize("depth", [80, 700])
def test_deep_lambda_defaults_are_flattened_before_native_dispatch(depth):
    import ast

    source = "import os\nf=" + "lambda x=" * depth + "0" + ":0" * depth + '\nos.getenv("SYNTHETIC_TOKEN")\n'
    try:
        ast.parse(source)
    except (SyntaxError, RecursionError, ValueError):
        assert python_facts.collect(source)["state"] == "parse_or_fact_limit"
        if depth == 80:
            pytest.fail("Supported CPython must parse the baseline lambda-default fixture.")
        pytest.skip("This CPython parser rejects the deeper historical input before observation.")
    assert python_facts.collect(source)["state"] == "parsed"
    assert receipt(Path("synthetic.py"), source)["python_lines"] == [3]


def test_many_sparse_function_names_do_not_exhaust_native_wire():
    source = (
        "import os\nf=["
        + ",".join("lambda:" + chr(0x4E00 + i) for i in range(14000))
        + ']\nos.getenv("SYNTHETIC_TOKEN")\n'
    )
    facts = python_facts.collect(source)
    assert facts["state"] == "parsed"
    wire = security_wire.request_for_file(Path("synthetic.py"), source, declared=False)
    assert wire is not None and len(wire) < security_wire.MAX_SINGLE_WIRE
    assert receipt(Path("synthetic.py"), source)["python_lines"] == [3]


def test_used_names_cache_only_retains_function_boundaries():
    import ast

    source = (
        "import os\ndef fixture():\n"
        + ("    x = " + " + ".join(f"a{i}" for i in range(2000)) + "\n") * 8
        + 'os.getenv("SYNTHETIC_TOKEN")\n'
    )
    try:
        tree = ast.parse(source)
    except (SyntaxError, RecursionError, ValueError):
        assert python_facts.collect(source)["state"] == "parse_or_fact_limit"
        return
    parser = python_facts.ParserFacts(tree)
    parser.node(tree)
    assert len(parser._used_cache) == 1
    assert len(next(iter(parser._used_cache.values()))) == 2000
    assert receipt(Path("synthetic.py"), source)["python_lines"] == [11]


def test_nested_function_fact_budget_covers_all_boundary_pops():
    import ast

    # Include class bodies, annotations, lambda defaults and nested functions.
    # Each enclosing function must retain the precise historical ast.walk
    # membership without charging a second traversal of a cached subtree.
    rows = ["import os"]
    for depth in range(36):
        indent = "    " * (depth * 2)
        rows.extend(
            [
                f"{indent}def f{depth}(arg: annotation{depth} = lambda: default{depth}):",
                f"{indent}    class C{depth}:",
            ]
        )
    rows.extend(
        [
            "    " * 72 + "value = " + "lambda x=" * 80 + "leaf" + ":body" * 80,
            'os.getenv("SYNTHETIC_TOKEN")',
        ]
    )
    source = "\n".join(rows) + "\n"
    tree = ast.parse(source)
    count = sum(1 for _ in ast.walk(tree))
    parser = python_facts.ParserFacts(tree)
    parser.node(tree)
    assert 0 <= 4 * count + 4 - parser.budget <= 4 * count
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            expected = {x.id for x in ast.walk(node) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Load)}
            bits = parser._used_cache[id(node)].bits
            indices = (
                bits if isinstance(bits, tuple) else [i for i in range(len(parser.used_name_table)) if bits >> i & 1]
            )
            assert {parser.used_name_table[i] for i in indices} == expected
    assert python_facts.collect(source)["state"] == "parsed"
    assert receipt(Path("synthetic.py"), source)["python_lines"] == [len(rows)]


def test_nested_dense_names_are_shared_before_packing():
    import ast

    names = [chr(0x4E00 + i) for i in range(10000)]
    source = "import os\nf=" + "lambda: " * 200 + "(" + ",".join(names) + ")\nos.getenv('SYNTHETIC_TOKEN')\n"
    tree = ast.parse(source)
    parser = python_facts.ParserFacts(tree)
    parser.node(tree)
    assert len(parser._used_cache) == 200
    assert len({id(mask) for mask in parser._used_cache.values()}) == 1
    assert len(next(iter(parser._used_cache.values()))) == 10000
    assert parser._used_memory > 15 * 1024 * 1024
    assert receipt(Path("synthetic.py"), source)["python_lines"] == [3]


def test_nested_distinct_dense_name_sets_do_not_expand_to_python_sets():
    import ast

    names = [chr(0x4E00 + i) for i in range(10000)]
    depth = 150
    source = (
        "import os\nf="
        + "".join(f"lambda: ({names[i]}, " for i in range(depth))
        + "("
        + ",".join(names[depth:])
        + ")"
        + ")" * depth
        + "\nos.getenv('SYNTHETIC_TOKEN')\n"
    )
    try:
        tree = ast.parse(source)
    except (SyntaxError, RecursionError, ValueError):
        assert python_facts.collect(source)["state"] == "parse_or_fact_limit"
        return
    parser = python_facts.ParserFacts(tree)
    parser.node(tree)
    assert len(parser._used_intern) == depth
    assert parser._used_memory > 15 * 1024 * 1024
    assert receipt(Path("synthetic.py"), source)["python_lines"] == [3]


def test_used_name_storage_budget_is_explicit_failure(monkeypatch):
    original_init = python_facts.ParserFacts.__init__

    def tiny_budget(self, tree):
        original_init(self, tree)
        self._used_memory = 0

    monkeypatch.setattr(python_facts.ParserFacts, "__init__", tiny_budget)
    source = "import os\ndef f(): return os.getenv('SYNTHETIC_TOKEN')\n"
    assert python_facts.collect(source)["state"] == "native_fact_limit"
    with pytest.raises(security_wire.SecurityProjectionError):
        security_wire.request_for_file(Path("synthetic.py"), source, declared=False)
