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


def test_used_name_observation_only_retains_direct_function_memberships():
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
    assert len(parser.functions) == 1
    facts = next(iter(parser.functions.values()))
    assert len(facts["used_direct"]) == 2000
    assert facts["used_children"] == []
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

            def expanded(identifier):
                row = parser.functions[str(identifier)]
                names = set(row["used_direct"])
                for child in row["used_children"]:
                    names.update(expanded(child))
                return names

            assert expanded(parser.ids[id(node)]) == expected
    assert python_facts.collect(source)["state"] == "parsed"
    assert receipt(Path("synthetic.py"), source)["python_lines"] == [len(rows)]


def test_nested_names_are_observed_once_before_native_membership():
    import ast

    names = [chr(0x4E00 + i) for i in range(10000)]
    source = "import os\nf=" + "lambda: " * 200 + "(" + ",".join(names) + ")\nos.getenv('SYNTHETIC_TOKEN')\n"
    tree = ast.parse(source)
    parser = python_facts.ParserFacts(tree)
    parser.node(tree)
    assert len(parser.functions) == 200
    assert sum(len(row["used_direct"]) for row in parser.functions.values()) == 10000
    assert sum(len(row["used_children"]) for row in parser.functions.values()) == 199
    assert receipt(Path("synthetic.py"), source)["python_lines"] == [3]


def test_nested_distinct_dense_name_sets_do_not_expand_to_python_sets():
    import ast

    names = [chr(0x4E00 + i) for i in range(10000)]
    depth = 80
    source = (
        "import os\nf="
        + "".join(f"lambda: ({names[i]}, " for i in range(depth))
        + "("
        + ",".join(names[depth:])
        + ")"
        + ")" * depth
        + "\nos.getenv('SYNTHETIC_TOKEN')\n"
    )
    tree = ast.parse(source)
    parser = python_facts.ParserFacts(tree)
    parser.node(tree)
    assert len(parser.functions) == depth
    assert sum(len(row["used_direct"]) for row in parser.functions.values()) == 10000
    assert sum(len(row["used_children"]) for row in parser.functions.values()) == depth - 1
    assert receipt(Path("synthetic.py"), source)["python_lines"] == [3]


def test_function_boundary_ids_precede_descendants_in_decorators_and_defaults():
    import ast

    source = (
        "import os\n"
        "@decorator(lambda: decorator_load)\n"
        "async def outer(arg=(lambda value=(lambda: default_load): value)):\n"
        "    @nested_decorator(lambda: nested_decorator_load)\n"
        "    def inner(arg=(lambda: nested_default_load)):\n"
        "        return lambda: body_load\n"
        "    return inner\n"
        "os.getenv('SYNTHETIC_TOKEN')\n"
    )
    tree = ast.parse(source)
    parser = python_facts.ParserFacts(tree)
    boundaries = [
        node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
    ]
    assert len(boundaries) == 8
    assert [parser.ids[id(node)] for node in boundaries] == list(range(1, len(boundaries) + 1))
    parser.node(tree)

    def expanded(identifier):
        row = parser.functions[str(identifier)]
        assert all(child > identifier for child in row["used_children"])
        names = set(row["used_direct"])
        for child in row["used_children"]:
            names.update(expanded(child))
        return names

    for node in boundaries:
        expected = {item.id for item in ast.walk(node) if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load)}
        assert expanded(parser.ids[id(node)]) == expected
    assert receipt(Path("synthetic.py"), source)["python_lines"] == [8]


@pytest.mark.parametrize(
    "source",
    [
        'z="$ARGUMENTS"\nx=' + "not " * 9000 + "1\n",
        'z="$ARGUMENTS"\n',
    ],
)
def test_symbolic_parse_memory_exhaustion_withholds_exemption(source, monkeypatch):
    import json

    if len(source) < 100:

        def fail(_content):
            raise MemoryError("synthetic parser limit")

        monkeypatch.setattr(python_facts.ast, "parse", fail)
    else:
        try:
            python_facts.ast.parse(source)
        except (SyntaxError, ValueError, RecursionError, OverflowError, MemoryError, UnicodeError):
            pass
        else:
            # A parser which accepts the source is allowed to prove the literal.
            pytest.skip("This interpreter parses the deep fixture; injected exhaustion covers the refusal.")
    assert python_facts.python_symbolic_reference_spans(Path("fixture.py"), source) == frozenset()
    wire = security_wire.request_for_file(Path("fixture.py"), source, declared=False)
    assert wire is not None and json.loads(wire)["python_symbolic"] == []


@pytest.mark.parametrize(("newline", "literal", "runtime"), [("\n", None, True), ("\r\n", 1, False), ("\r", 1, False)])
def test_shell_read_keeps_historical_physical_line_boundary(newline, literal, runtime):
    # The historical regex requires LF, EOF, or a semicolon after a shell
    # assignment; CR bytes must not silently become an exemption.
    result = receipt(Path("fixture.sh"), 'TOKEN="$(printenv TOKEN)"' + newline)
    assert result["literal"] == literal
    assert bool(result["shell_findings"]) is runtime
