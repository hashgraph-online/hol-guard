"""Check constant Python file helpers embedded in JavaScript."""

import pytest

from codex_plugin_scanner.integrations.process_evidence import process_evidence

FILE_CHECK = """import {spawnSync} from 'node:child_process';
const code = String.raw`
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW)
os.close(fd)
`;
spawnSync('python3', ['-I', '-S', '-c', code, path]);
"""


@pytest.mark.parametrize(
    ("expression", "recognized"),
    [
        ("name.lower().endswith(('.mp4', '.webm'))", True),
        ("name.endswith('.txt')", True),
        ("name.lower().endswith(sys.argv[2])", False),
        ("name.endswith(('.txt', sys.argv[2]))", False),
        ("name.endswith('.txt', 0)", False),
        ("name.endswith(*('.txt',))", False),
        ("name.endswith(())", False),
        ("name.endswith(suffix='.txt')", False),
        ("name.lower(1).endswith('.txt')", False),
        ("name.split('/')[0].endswith('.txt')", False),
        ("name.split('/').endswith('.txt')", False),
        ("name.lower().endswith(('.txt',)) or eval(name)", False),
    ],
)
def test_static_file_suffix_limits(expression, recognized):
    pytest.importorskip("tree_sitter_javascript")
    script = FILE_CHECK.replace("fd = os.open", f"name = sys.argv[1]\nlimit = 20 if {expression} else 5\nfd = os.open")
    assert process_evidence(script, ".mjs").lines == ({1, 9} if recognized else set())


def test_static_file_script_requires_inert_initialization():
    pytest.importorskip("tree_sitter_javascript")
    assert process_evidence(FILE_CHECK, ".mjs").lines == {1, 7}
    assert not process_evidence(FILE_CHECK.replace("os.close(fd)", "os.close(fd)\n" * 500), ".mjs").lines
    for prefix in (
        "setup();",
        "const String = factory;",
        "const Set = factory;",
        "const data = new Set(source);",
        "const value = helper();",
        "class Init {static { setup(); }}",
        "String.raw = alternate;",
        "import {String} from 'node:fs';",
    ):
        assert not process_evidence(prefix + "\n" + FILE_CHECK, ".mjs").lines


@pytest.mark.parametrize(
    "extra",
    [
        "sorted(sys.argv[1:], key=eval)",
        "os.open = other",
        "import socket",
        "import os as sys",
        "f = eval",
        "os.system(sys.argv[1])",
        "os.environ.clear()",
        "sys.modules.clear()",
        "open(sys.argv[1])",
        "os = sys",
        "getattr(os, sys.argv[1])()",
        "${input}",
    ],
)
def test_dynamic_file_scripts_keep_original_findings(extra):
    pytest.importorskip("tree_sitter_javascript")
    assert not process_evidence(FILE_CHECK.replace("os.close(fd)", extra), ".mjs").lines
