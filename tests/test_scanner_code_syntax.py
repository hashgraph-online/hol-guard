"""Dynamic calls are found in code and ignored in comments and Python text."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from codex_plugin_scanner.checks.code_quality import check_no_eval, check_no_shell_injection
from codex_plugin_scanner.checks.code_syntax import script_without_comments


def _eval_found(tmp_path: Path, name: str, source: str) -> bool:
    (tmp_path / name).write_text(source, encoding="utf-8")
    return not check_no_eval(tmp_path).passed


def _shell_found(tmp_path: Path, name: str, source: str) -> bool:
    (tmp_path / name).write_text(source, encoding="utf-8")
    return not check_no_shell_injection(tmp_path).passed


@pytest.mark.parametrize(
    "source",
    (
        "model.eval()",
        "self.fusion.eval()\nload_model().eval()",
        "frame.eval('a + b')",
        "\ufeffmodel.eval()",
        "# eval(source) is not used here\nmodel.eval()",
        'def infer():\n    """Avoid eval(source)."""\n    model.eval()',
        'class Model:\n    """Never calls eval(x) on input."""\n    def eval(self):\n        return self\n',
        'message = "eval(source) is not allowed"\n',
        "# do not use new Function() in the page\nvalue = 1\n",
        "BLOCKED = {'eval', 'exec'}\nfound = node.id in BLOCKED or node.func is eval\n",
    ),
)
def test_python_methods_comments_and_text_are_quiet(tmp_path: Path, source: str) -> None:
    assert not _eval_found(tmp_path, "module.py", source)


@pytest.mark.parametrize(
    "source",
    (
        "eval(source)",
        "(eval)(source)",
        "evaluate = eval\nevaluate(source)",
        "builtins.eval(source)",
        "__builtins__.eval(source)",
        "import builtins as b\nb.eval(source)",
        "import builtins as b\nevaluate = b.eval\nevaluate(source)",
        "from builtins import eval as evaluate\nevaluate(source)",
        "import functools\nrun = functools.partial(eval, source)\nrun()",
        "values = list(map(eval, lines))",
        "sort(key=eval)",
        "def pick():\n    return eval\n",
        "if (run := eval):\n    pass\n",
        "text = f'{eval(user_input)}'",
        'text = f"{x + f"{eval(source)}"}"',
        "class Model:\n    def eval(self):\n        return eval(self.text)\n",
        "# harmless\nmodel.eval()\neval(source)",
        'exec("eval(source)")',
        'subprocess.run(["python", "-c", "eval(source)"])',
        'Path("a.js").write_text("eval(source)")',
        'page.evaluate("new Function(source)()")',
        "if :\n    eval(source)",
        "\x00eval(source)",
    ),
)
def test_python_dynamic_eval_is_found(tmp_path: Path, source: str) -> None:
    assert _eval_found(tmp_path, "module.py", source)


@pytest.mark.parametrize("suffix", (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"))
@pytest.mark.parametrize(
    "source",
    (
        "const a = 1; // eval(x) is never called\n",
        "/*\n * eval(x)\n * new Function(x)\n */\nrun();\n",
        "const half = (a + b) / 2; // eval(x)\nconst c = d / 2;\n",
        "const t = `a ${b ? 'c' : `d ${e}`} f`; // eval(x)\n",
        "if (ok) /[/']/.test(a); // it's eval(x)\n",
        "class A { go() { const self = this; self.eval(a); } }\n",
    ),
)
def test_script_comments_are_quiet(tmp_path: Path, suffix: str, source: str) -> None:
    assert not _eval_found(tmp_path, f"module{suffix}", source)


@pytest.mark.parametrize("suffix", (".js", ".tsx"))
@pytest.mark.parametrize(
    "source",
    (
        "eval(x);\n",
        "window.eval(x);\n",
        "self.eval(x);\n",
        "self?.eval(x);\n",
        "const value = {} / eval(payload); // '/\n",
        "const value = {} / eval(payload) / 'b';\n",
        "a++ / eval(x) / '/';\n",
        "(a) / eval(x) / 2;\n",
        "total! / eval(x) / 2;\n",
        "obj.return / eval(x) / 2;\n",
        "const a = '//'; eval(x);\n",
        'const a = "it\'s"; eval(x); const b = "it\'s";\n',
        "const a = /'/; eval(x); const b = /'/;\n",
        "const a = /[/']/; eval(x); const b = /'/;\n",
        "const t = `${eval(x)}`;\n",
        "const t = `a ${`b ${eval(x)}`} '`; const u = '';\n",
        "// note\u2028eval(x);\n",
        "// note\reval(x);\n",
        "/* a */ eval(x); /* b */\n",
        "<p>'</p>; eval(x); // '\n",
        "const a = 'open; eval(x);\n",
        "x = y /* ' */; eval(x) /* ' */;\n",
        "const a = 'b\\\n'; eval(x); const c = 'd';\n",
        "for await (const a of b) /'/.test(a); eval(x); /'/.test(a);\n",
        "const note = 'Warning: eval(x) is not permitted';\n",
        "const url = 'https://example.invalid'; eval(x);\n",
        "setTimeout('eval(x)', 1);\n",
        "const s = 'eval(x)'; setTimeout(s, 1);\n",
        "node.innerHTML = 'click eval(x)';\n",
        "node['innerHTML'] = 'click eval(x)';\n",
        "const run = new Function(x);\n",
        "const run = new Function('a', 'return eval(a)');\n",
        "import('data:text/javascript,eval(x)');\n",
        "#!/usr/bin/env node\neval(x);\n",
    ),
)
def test_script_dynamic_calls_are_found(tmp_path: Path, suffix: str, source: str) -> None:
    assert _eval_found(tmp_path, f"module{suffix}", source)


@pytest.mark.parametrize(
    ("source", "found"),
    (
        ("// exec(`git log ${name}`)\nrun();\n", False),
        ("/* exec(`git log ${name}`) */\nrun();\n", False),
        ("exec(`git log ${name}`);\n", True),
        ("exec(`echo '${userInput}'`);\n", True),
        ("exec(`git log ${name}`); // done\n", True),
        ("require('child_process').exec(`git log ${name}`); // done\n", True),
        ("const c = `git log ${name}`; // built here\nexecSync(c);\n", True),
        ("const c = `git log ${name}`;\n// execSync(c);\nrun();\n", False),
        ('exec("git log " + name);\n', True),
        ("child_process.execSync('git log ' + name);\n", True),
        ("const c = 'git log ' + name;\nexecSync(c);\n", True),
        ('exec("git log " + "--oneline");\n', False),
        ('exec("git log");\nconst label = "a" + name;\n', False),
        ('pattern.exec("a" + name);\n', False),
        ('spawn("git", ["log", "a" + name]);\n', False),
        ('// exec("git log " + name)\nrun();\n', False),
    ),
)
def test_shell_examples_in_comments_are_quiet(tmp_path: Path, source: str, found: bool) -> None:
    assert _shell_found(tmp_path, "module.ts", source) is found


@pytest.mark.parametrize(
    "source",
    (
        "a = {} / b",
        "a = 'open",
        "a = `open",
        "a = `${b",
        "/* open",
        "a = /open",
        "f(a]",
        "}",
        "a = <b/>",
        "a\\u0062 = 1",
    ),
)
def test_a_script_that_cannot_be_read_reliably_keeps_the_text_check(source: str) -> None:
    assert script_without_comments(source) is None


def test_reading_a_script_keeps_its_length_and_lines() -> None:
    source = "a('b(c'); // d\r\n/* e\n f */ g(/h(/);\n"
    code = script_without_comments(source)
    assert code is not None
    assert len(code) == len(source)
    assert code.splitlines() == ["a('b(c');     ", "    ", "      g(/h(/);"]


@pytest.mark.parametrize(
    "source",
    (
        '"""eval(input())"""\nexec(__doc__)\n',
        'import inspect, sys\n\ndef f():\n    """eval(input())"""\n\nexec(inspect.getdoc(f))\n',
        'import os, sys\nos.execl(sys.executable, sys.executable, "-c", "eval(input())")\n',
        'import os, sys\nos.posix_spawn(sys.executable, [sys.executable, "-c", "eval(input())"], {})\n',
        'import asyncio\nasyncio.create_subprocess_exec("python3", "-c", "eval(input())")\n',
    ),
)
def test_python_text_the_file_can_run_is_found(tmp_path: Path, source: str) -> None:
    assert _eval_found(tmp_path, "plugin.py", source)


@pytest.mark.parametrize(
    ("source", "found"),
    (
        ("console.log(self); self.eval(source);\n", True),
        ("start(self, 1);\nself.eval(source);\n", True),
        ("if (self) { self.eval(source); }\n", True),
        ("const scope = { self: 1 };\nself.eval(source);\n", True),
        ("function go(self) { self.eval(a); }\n", False),
        ("const go = (self, a) => self.eval(a);\n", False),
        ("const go = (self: Frame): void => self.eval(a);\n", False),
        ("const go = self => self.eval(a);\n", False),
        ("class A { go(a, self) { self.eval(a); } }\n", False),
        ("const { self } = scope;\nself.eval(a);\n", False),
        ("import { self } from './frame';\nself.eval(a);\n", False),
    ),
)
def test_worker_eval_is_quiet_only_where_the_name_is_bound(tmp_path: Path, source: str, found: bool) -> None:
    assert _eval_found(tmp_path, "plugin.ts", source) is found


def test_a_long_list_naming_self_is_read_quickly(tmp_path: Path) -> None:
    started = time.monotonic()
    assert _eval_found(tmp_path, "plugin.js", "go(" + "self, " * 40_000 + "1);\nself.eval(a);\n")
    assert time.monotonic() - started < 10


def test_every_closing_comment_spelling_keeps_the_text_check() -> None:
    assert script_without_comments("const a = 1; --!> eval(a)\n") is None


@pytest.mark.parametrize(
    "source",
    (
        'const n = 1. / /"/.source.length; const s = "//"; eval(payload);\n',
        'const n = 1. in /"/; const s = "//"; eval(payload);\n',
        "const n = 017.in / 2; eval(payload);\n",
        "const n = 1.5e+3 / 2 / 0x1f / 1_000n; eval(payload); // done\n",
    ),
)
def test_numbers_do_not_hide_a_call(tmp_path: Path, source: str) -> None:
    assert _eval_found(tmp_path, "plugin.js", source)


def test_a_comment_after_numbers_is_quiet(tmp_path: Path) -> None:
    source = "const n = 1. / 2 / .5 / list[0].size / 1e3; // eval(payload)\n"
    assert not _eval_found(tmp_path, "plugin.js", source)


@pytest.mark.parametrize(
    ("argument", "found"),
    (
        ('"git " + "log " + name', True),
        ("\"git \" +\n  'log ' + (name)", True),
        ('"git " + "log " + "--oneline"', False),
        ('"git log"', False),
    ),
)
def test_a_joined_command_counts_only_with_a_value(tmp_path: Path, argument: str, found: bool) -> None:
    source = f"const {{ exec }} = require('child_process');\nexec({argument});\n"
    assert _shell_found(tmp_path, "plugin.js", source) is found
