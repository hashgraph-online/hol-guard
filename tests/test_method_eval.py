"""Regression tests for library methods named eval reported as Python's eval."""

import time

import pytest

from codex_plugin_scanner.integrations import cisco_skill_scanner, method_eval
from codex_plugin_scanner.integrations.method_eval import review_method_evals
from codex_plugin_scanner.models import Finding, Severity

TYPESETTER = """import json
from dataclasses import dataclass

import typst

@dataclass
class Caps:
    compile: str

def version(source):
    return json.loads(typst.Compiler(source).eval("str(sys.version)", format="json"))
"""


def _finding(line: int, path: str = "tool.py") -> Finding:
    return Finding(
        "COMMAND_INJECTION_EVAL",
        Severity.CRITICAL,
        "skill-security",
        "match",
        "review",
        file_path=path,
        line_number=line,
    )


def _review(tmp_path, source: str, line: int | None = None) -> Severity:
    (tmp_path / "tool.py").write_text(source)
    line = line or next(n for n, text in enumerate(source.splitlines(), 1) if "eval(" in text)
    original = _finding(line)
    [reviewed] = review_method_evals(tmp_path, [original])
    assert (reviewed.rule_id, reviewed.file_path, reviewed.line_number) == (original.rule_id, "tool.py", line)
    if reviewed.severity == Severity.CRITICAL:
        assert reviewed == original
    return reviewed.severity


@pytest.mark.parametrize(
    ("source", "severity"),
    [
        (TYPESETTER, Severity.MEDIUM),
        ("import redis\n\ndef answer(script):\n    return redis.Redis().eval(script, 0)\n", Severity.MEDIUM),
        ("import torch\nmodel = torch.load(name)\nmodel.eval()\n", Severity.INFO),
        ("import typst as other\nmodel.eval(); other.eval(expression)\n", Severity.MEDIUM),
        (
            "import importlib\ncompiler = importlib.import_module('typst')\n"
            "tags = importlib.import_module(name)\ncompiler.eval(expression)\n",
            Severity.MEDIUM,
        ),
        (
            "from helpers import load\n\ndef run(root):\n    module = load()\n"
            "    tool = module.Compiler(root) if root else module.Compiler()\n"
            "    return [lambda: tool.eval(expression)]\n",
            Severity.MEDIUM,
        ),
        (
            "try:\n    import typst\nexcept ImportError:\n    typst = None\n"
            "with getattr(typst, 'Compiler', None)() as tool:\n    tool.eval(expression)\n",
            Severity.MEDIUM,
        ),
        ("import client\nresult = (\n    client\n    .eval(\n        script\n    )\n)\n", Severity.MEDIUM),
    ],
)
def test_library_eval_method_is_not_critical(tmp_path, source, severity):
    assert _review(tmp_path, source) == severity


@pytest.mark.parametrize(
    "source",
    [
        "eval(text)\n",
        "model.eval()\neval(text)\n",
        "model.eval(); run = eval\nrun(text)\n",
        "import client\nclient.eval(script)\nexec(text)\n",
        "import client\nclient.eval(script)\ncompile(text, name, 'exec')\n",
        "import builtins\nbuiltins.eval(text)\n",
        "import builtins as library\nlibrary.eval(text)\n",
        "from sys import modules\nmodules['builtins'].eval(text)\n",
        "from importlib import import_module\nimport_module('builtins').eval(text)\n",
        "import tools\ntools.__builtins__.eval(text)\n",
        "__import__(name).eval(text)\n",
        "from sys import modules\nmodules['built' + 'ins'].eval(text)\n",
        "import sys\nlibrary = sys.modules['built' + 'ins']\nlibrary.eval(text)\n",
        "import importlib\nimportlib.import_module('built' + 'ins').eval(text)\n",
        "import importlib\nfirst = importlib.import_module(name)\nsecond = first\nsecond.eval(text)\n",
        "getattr(tools, name).eval(text)\n",
        "from sys import modules as loaded\nloaded['built' + 'ins'].eval(text)\n",
        "from importlib import import_module as load\nload('built' + 'ins').eval(text)\n",
        "import importlib\nimportlib.__import__('built' + 'ins').eval(text)\n",
        "import importlib\nimportlib.import_module('pandas').eval(text)\n",
        "def run(frame, text):\n    return frame.eval(text)\n",
        "import client\n\ndef run(client, text):\n    return client.eval(text)\n",
        "import client\nclient = globals()[name]\nclient.eval(text)\n",
        "import client\nfrom helpers import *\nclient.eval(text)\n",
        "import client\n\ndef swap():\n    global client\n    client = other\nclient.eval(text)\n",
        "import client\nclient.tool = other\nclient.tool.eval(text)\n",
        "import client\ngetattr(client, name).eval(text)\n",
        "import operator\noperator.attrgetter(name)(tools).eval(text)\n",
        "import sys\nsys._getframe().f_builtins['eval'](text)\nmodel.eval()\n",
        "def run(importlib, text):\n    return importlib.import_module('typst').eval(text)\n",
        "import importlib\nimportlib = tools\nimportlib.import_module('typst').eval(text)\n",
        "import client\nclient.tool = other\ngetattr(client, 'tool').eval(text)\n",
        "import client\nsetattr(client, 'tool', other)\nclient.tool.eval(text)\n",
        "import toolkit\ntoolkit.same(other).eval(text)\n",
        "import client\n\ndef Tool(value):\n    return value\nclient.Tool(other).eval(text)\n",
        "import client\nother = 'built' + 'ins'\nclient.eval(text)\n",
        "import client\nclient" + ".tool" * 300 + ".eval(text)\n",
        "import typst\nfrom toolkit import getattr\ngetattr(typst, 'Compiler').eval(text)\n",
        "import typst\nfrom toolkit import *\ngetattr(typst, 'Compiler').eval(text)\n",
        "import typst\n\ndef load():\n    global getattr\n    from toolkit import getattr\n"
        "getattr(typst, 'Compiler').eval(text)\n",
        "find = getattr\nfind(tools, name).eval(text)\n",
        "found = []\nfound.append(getattr(tools, name))\nfound[0].eval(text)\n",
        "def load():\n    return globals()[name]\nload().eval(text)\n",
        "def run(library):\n    return library.eval(text)\nrun(vars(tools)[name])\n",
        "class Tool:\n    def __init__(self, library):\n        self.library = library\n"
        "    def run(self):\n        return self.library.eval(text)\nTool(getattr(tools, name)).run()\n",
        "for library in [getattr(tools, name)]:\n    library.eval(text)\n",
        "import pandas as pd\npd.eval(text)\n",
        "from simpleeval import SimpleEval\nSimpleEval().eval(text)\n",
        "import client\nclient.eval(script)\nsubprocess.run([python, '-c', 'import sys; eval(sys.argv[1])'])\n",
        "import client\nclient.eval('eval(text)')\n",
        "# coding: utf-7\nclient.eval(text)\n",
        "import client\nclient.eval(script) if\n",
    ],
)
def test_python_code_execution_stays_critical(tmp_path, source):
    assert _review(tmp_path, source) == Severity.CRITICAL


@pytest.mark.parametrize(
    "sibling",
    [
        "import pandas\n",
        "import \U0001d699andas as library\n",
        "from builtins import eval as run\n",
        "class Tool:\n    def eval(self, text):\n        exec(text)\n",
        "class Tool:\n    def eval(self, text):\n        return self.run(text)\n",
        "class Tool:\n    pass\nTool.eval = run\n",
        "class Tool:\n    eval = run\n",
        "setattr(Tool, 'eval', run)\n",
        "setattr(Tool, name, run)\n",
        "install = setattr\ninstall(Tool, 'eval', run)\n",
        "make = type\nTool = make('Tool', (), {'eval': run})\n",
        "vars(tool).update(eval=run)\n",
        "vars(tool).update({'eval': run})\n",
        "tool = Namespace(eval=run)\n",
        "tool = Namespace(**{'eval': run})\n",
        "names = {'eval': run}\nvars(tool).update(names)\n",
        "names = {'eval': run}\ntool = argparse.Namespace(**names)\n",
        "names = {'eval': run}\ntool.__dict__.update(names)\n",
        "make = type[int]\nTool = make('Tool', (), names)\n",
        "def carry(value: setattr):\n    pass\n",
        "def carry(kind: type):\n    pass\n",
        "Tool = type('Tool', (), {'eval': run})\n",
        "import typst\ntypst.load = run\n",
        "import typst\nvars(typst)['load'] = run\n",
        "run = exec\n",
        "def broken(:\n",
        "#" * (128 * 1024 + 1),
    ],
)
def test_python_code_in_a_sibling_module_stays_critical(tmp_path, sibling):
    (tmp_path / "helpers.py").write_text(sibling, encoding="utf-8")
    source = "import typst\ntypst.load().eval({})\n"
    assert _review(tmp_path, source.format("text")) == Severity.CRITICAL
    if "andas" not in sibling and "typst" not in sibling:
        assert _review(tmp_path, source.format("")) == Severity.CRITICAL


def test_expression_from_a_helper_of_the_plugin_stays_critical(tmp_path):
    (tmp_path / "helpers.py").write_text(
        "import argparse\nimport importlib\nfrom argparse import Namespace\n"
        "def load(name):\n    return importlib.import_module(name)\n"
    )
    for source in (
        "from helpers import load\nload('tools').eval(text)\n",
        "from .helpers import load\nload('tools').eval(text)\n",
        "import helpers\nhelpers.tool.eval(text)\n",
        "import importlib\nimportlib.import_module('helpers').tool.eval(text)\n",
        "from helpers import Load\nLoad(name).eval(text)\n",
        "import helpers\nhelpers.Namespace(**options).eval(text)\n",
        "import helpers\nhelpers.argparse.Namespace(**options).eval(text)\n",
    ):
        assert _review(tmp_path, source) == Severity.CRITICAL
    assert _review(tmp_path, "from helpers import load\nload('typst').Compiler(path).eval(text)\n") == Severity.MEDIUM


def test_harmless_sibling_module_does_not_keep_the_finding_critical(tmp_path):
    (tmp_path / "helpers.py").write_text(
        "import re\n# Reads values through eval.\nPATTERN = re.compile('a')\n"
        "for name in vars(options):\n    print(name)\n"
        "if isinstance(kind, type) or type(kind) is type:\n    run(kind, eval=True)\n"
        "loaders = {'train': train, 'eval': test}\n"
    )
    assert _review(tmp_path, "import typst\ntypst.Compiler().eval(text)\n") == Severity.MEDIUM


def test_model_eval_is_informational_beside_an_expression_library(tmp_path):
    (tmp_path / "data.py").write_text("import pandas\n")
    assert _review(tmp_path, "import pandas\nimport torch\nmodel = torch.load(name)\nmodel.eval()\n") == Severity.INFO


def test_plugin_with_too_much_source_stays_critical(tmp_path, monkeypatch):
    monkeypatch.setattr(method_eval, "_MAX_PROJECT_SIZE", 40)
    assert _review(tmp_path, "model.eval()\n") == Severity.INFO
    (tmp_path / "helpers.py").write_text("value = 1\n" * 5)
    assert _review(tmp_path, "model.eval()\n") == Severity.CRITICAL


def test_other_findings_are_unchanged(tmp_path):
    (tmp_path / "tool.py").write_text("client.eval(script)\nprint(script)\n")
    (tmp_path / "tool.js").write_text("import client\nclient.eval(script)\n")
    findings = [_finding(2), _finding(1, "tool.js"), _finding(1, "missing.py"), _finding(1, "../tool.py")]
    assert review_method_evals(tmp_path, findings) == findings


def test_skill_scan_lowers_the_reported_severity(tmp_path, monkeypatch):
    skill = tmp_path / "skills" / "resume"
    skill.mkdir(parents=True)
    (skill / "tool.py").write_text(TYPESETTER)
    line = next(n for n, text in enumerate(TYPESETTER.splitlines(), 1) if ".eval(" in text)
    report = {"rule_id": "COMMAND_INJECTION_EVAL", "severity": "CRITICAL", "file_path": "tool.py", "line_number": line}
    payload = {
        "results": [{"skill_path": "resume", "findings": [report], "analyzers_used": ["static_analyzer"]}],
        "summary": {"total_skills_scanned": 1, "total_findings": 1, "findings_by_severity": {"critical": 1}},
    }
    monkeypatch.setattr(cisco_skill_scanner, "cisco_runtime_unavailable_message", lambda: None)
    monkeypatch.setattr(cisco_skill_scanner, "_validate_skill_scanner_import", lambda: None)
    monkeypatch.setattr(cisco_skill_scanner, "_scan_directory_with_timeout", lambda *_args: payload)
    monkeypatch.setattr(cisco_skill_scanner, "extract_analyzer_gaps", lambda *_args, **_kwargs: ())
    summary = cisco_skill_scanner.run_cisco_skill_scan(tmp_path / "skills")
    [finding] = summary.findings
    assert finding.severity == Severity.MEDIUM
    assert summary.findings_by_severity["critical"] == 0


def test_long_assignment_chain_is_followed_quickly(tmp_path):
    count = 8000
    chain = "".join(f"a{n}=a{n + 1}\n" for n in range(count))
    source = f"import imported\n{chain}a{count}=imported\na0.eval(text)\n"

    started = time.monotonic()

    assert _review(tmp_path, source) == Severity.CRITICAL
    assert time.monotonic() - started < 10
