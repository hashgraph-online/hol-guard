"""Regression tests for ambiguous static matches on process launches."""

import asyncio
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.integrations.cisco_mcp_analysis import _scan_targets_multi
from codex_plugin_scanner.integrations.cisco_mcp_inputs import InputCoverage, StaticScanTarget
from codex_plugin_scanner.integrations.process_evidence import process_evidence, review_processes
from codex_plugin_scanner.models import Finding, Severity

GIT = """import subprocess
def check(root, args):
    return subprocess.run(["git", "-C", root] + args, stdout=subprocess.PIPE)
check(folder, ["ls-files", "--error-unmatch", "--", name])
"""
JS = """import { spawn } from 'node:child_process';
const run = (program, args) => spawn(program, args, {stdio: 'ignore'});
run('unzip', ['-tq', archive]);
"""


@pytest.mark.parametrize(
    ("setup", "lookup", "local"),
    [
        ("requests = {}\n    requests[key] = item", "requests.get(key, {})", True),
        ("import requests", "requests.get(key)", False),
        ("requests = {}\n    requests = client", "requests.get(key)", False),
        ("requests = {}\n    import client as requests", "requests.get(key)", False),
        ("requests = {}\n    global_var = requests", "requests.get(key)", False),
        ("requests = {}", "requests.get(client.get(key))", False),
        ("requests = {}", "requests.get(key); client.get(key)", False),
        ("requests = {}", "(lambda requests: requests.get(key))(client)", False),
        ("requests = {}", "requests.get(key) if", False),
    ],
)
def test_local_request_index(tmp_path, setup, lookup, local):
    source = f"def lookup(key, item):\n    {setup}\n    return {lookup}\n"
    (tmp_path / "index.py").write_text(source)
    original = Finding(
        "DATA_EXFIL_NETWORK_REQUESTS",
        Severity.MEDIUM,
        "security",
        "match",
        "review",
        file_path="index.py",
        line_number=source.count("\n"),
    )
    [reviewed] = review_processes(tmp_path, [original])
    if local:
        assert reviewed.severity == Severity.INFO
        assert "dictionary" in reviewed.description
        assert reviewed.line_number == original.line_number
    else:
        assert reviewed == original


def test_default_argument_uses_outer_client(tmp_path):
    source = "def query(key=requests.get(url)):\n    requests = {}\n    return requests.get(key)\n"
    (tmp_path / "query.py").write_text(source)
    findings = [
        Finding(
            "DATA_EXFIL_NETWORK_REQUESTS",
            Severity.MEDIUM,
            "security",
            "match",
            "review",
            file_path="query.py",
            line_number=line,
        )
        for line in (1, 3)
    ]
    result = review_processes(tmp_path, findings)
    assert result[0] == findings[0]
    assert result[1].severity == Severity.INFO


def test_review_only_matching_file_and_line(tmp_path):
    (tmp_path / "check.py").write_text(GIT)
    findings = [
        Finding(
            "COMMAND_INJECTION_OS_SYSTEM",
            Severity.CRITICAL,
            "security",
            "match",
            "review",
            file_path="check.py",
            line_number=line,
        )
        for line in (3, 4, None)
    ]
    reviewed = review_processes(tmp_path, findings)
    assert reviewed[0].severity == Severity.MEDIUM
    assert reviewed[0].line_number == 3
    assert reviewed[1:] == findings[1:]


@pytest.mark.parametrize(
    "source",
    [
        GIT.replace("stdout=", "shell=True, stdout="),
        GIT.replace("stdout=", "env=untrusted, stdout="),
        GIT.replace("stdout=", "env=None, stdout="),
        GIT.replace('"--", ', ""),
        GIT.replace('"git"', "program"),
        GIT + "check(folder, args)\n",
        GIT + "other = check\n",
        GIT.replace("return ", "args.append(extra); return "),
        GIT.replace("return ", "other(); return "),
        GIT + "subprocess.run(args)\n",
        GIT + "if",
        GIT + "#" * 131072,
    ],
)
def test_uncertain_python_preserves_findings(source, tmp_path):
    path = tmp_path / "check.py"
    path.write_text(source)
    assert not process_evidence(source, ".py", root=tmp_path, path=path).lines


INDEX_CHECK = """import os, subprocess, json
KEEP = ('PATH', 'HOME')
def lookup(root, args, allowed=(0, 1)):
    base = {name: os.environ[name] for name in KEEP if name in os.environ}
    result = subprocess.run(['git', '-C', root] + args, env={**base, 'LC_ALL': 'C'})
    if result.returncode not in allowed:
        raise ValueError('check failed')
    return result
def main():
    path = json.loads('"file"')
    return lookup(folder, ['ls-files', '--error-unmatch', '--', path])
if __name__ == '__main__':
    main()
"""


def test_git_check_inside_local_file_utility(tmp_path):
    path = tmp_path / "index.py"
    path.write_text(INDEX_CHECK)
    assert not process_evidence(INDEX_CHECK, ".py").lines
    evidence = process_evidence(INDEX_CHECK, ".py", root=tmp_path, path=path)
    assert evidence.lines == {5}
    assert "json.loads" in evidence.masked
    assert "os.environ" not in evidence.masked


@pytest.mark.parametrize(
    "extra",
    [
        "import extension",
        "from os import system",
        "register_observer()",
        "subprocess.run = fn",
        "os.environ.update(data)",
        "settings = os.environ",
        "sys.modules.clear()",
        "globals().update(data)",
        "KEEP = ('OTHER',)",
        "lookup(folder, args)",
        "def mutate():\n    global lookup\n    lookup = other",
        "def mutate():\n    os.system(command)",
        "def lookup(root, args):\n    return None",
    ],
)
def test_uncertain_file_utility_retains_process_finding(extra, tmp_path):
    path = tmp_path / "index.py"
    source = INDEX_CHECK + extra + "\n"
    path.write_text(source)
    assert not process_evidence(source, ".py", root=tmp_path, path=path).lines


@pytest.mark.parametrize(
    ("name", "caller"),
    [
        ("other.py", "from wrap import check\ncheck('.', supplied_args)"),
        ("launch", "#!/usr/bin/python3\nimport wrap"),
        ("start.sh", "python -c 'from wrap import check'"),
        ("config.json", "importlib.import_module(name)"),
        ("large.txt", "x" * 524289),
    ],
)
def test_wrapper_requires_complete_package_scope(tmp_path, name, caller):
    path = tmp_path / "wrap.py"
    path.write_text(GIT)
    assert process_evidence(GIT, ".py", root=tmp_path, path=path).lines == {3}
    nested = tmp_path / "scripts"
    nested.mkdir()
    (nested / name).write_text(caller)
    assert not process_evidence(GIT, ".py", root=tmp_path, path=path).lines


SEPARATE_TOOL = """#!/usr/bin/env python3
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

FILES = {'scripts/wrap.py': '100644'}

def read(repo, *args):
    return subprocess.run(['git', '-C', str(repo), *args], check=True, capture_output=True).stdout

if __name__ == '__main__':
    print(json.dumps({name: hashlib.sha256(Path(name).read_bytes()).hexdigest() for name in FILES}))
"""


def _launch_severity(root, script, line):
    finding = Finding(
        "COMMAND_INJECTION_OS_SYSTEM",
        Severity.CRITICAL,
        "security",
        "match",
        "review",
        file_path=script,
        line_number=line,
    )
    return review_processes(root, [finding])[0].severity


def test_separate_maintainer_tool_does_not_hide_fixed_git_arguments(tmp_path):
    scripts = tmp_path / "skills" / "publish" / "scripts"
    scripts.mkdir(parents=True)
    (scripts / "wrap.py").write_text(GIT)
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "vendor-files.py").write_text(SEPARATE_TOOL)
    assert _launch_severity(tmp_path, "skills/publish/scripts/wrap.py", 3) == Severity.MEDIUM


@pytest.mark.parametrize(
    ("name", "extra"),
    [
        ("tool.py", "import wrap"),
        ("tool.py", "from wrap import check"),
        ("tool.py", "from . import wrap"),
        ("tool.py", "from . import *"),
        ("tool.py", "from helpers import launch"),
        ("tool.py", "from os import *"),
        ("tool.py", "from sys import modules"),
        ("tool.py", "loaded = sys . modules"),
        ("tool.py", "import importlib"),
        ("tool.py", "import pkgutil"),
        ("tool.py", "run = exec"),
        ("tool.py", "run = getattr(sys, name)"),
        ("tool.py", "run = __builtins__"),
        ("tool.py", "run = json.__loader__"),
        ("tool.py", "subprocess.run([sys.executable, '-c', 'from wrap import check'])"),
        ("tool.py", "if"),
        ("subprocess.py", ""),
        ("Subprocess.py", ""),
        ("os/__init__.py", ""),
        ("sitecustomize.py", ""),
        ("tool.pyw", ""),
        ("tool", ""),
    ],
)
def test_related_python_keeps_git_finding_critical(tmp_path, name, extra):
    (tmp_path / "wrap.py").write_text(GIT)
    path = tmp_path / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(SEPARATE_TOOL + extra + "\n")
    assert _launch_severity(tmp_path, "wrap.py", 3) == Severity.CRITICAL


def test_tool_with_another_source_encoding_keeps_git_finding_critical(tmp_path):
    (tmp_path / "wrap.py").write_text(GIT)
    (tmp_path / "tool.py").write_text("# coding: utf-7\n" + SEPARATE_TOOL)
    assert _launch_severity(tmp_path, "wrap.py", 3) == Severity.CRITICAL


@pytest.mark.parametrize(
    ("command", "severity"),
    [
        ("python3 -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' wrap.py", Severity.MEDIUM),
        ("python3 -c 'import sys; import wrap'", Severity.CRITICAL),
        ("python3 -c 'import sys; from wrap import check'", Severity.CRITICAL),
        ('python3 -c "import $(true; printf wrap)"', Severity.CRITICAL),
        ("python3 -c 'import ast, wrap; ast.parse(source)' wrap.py", Severity.CRITICAL),
        (
            "custom-launcher python3 -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' wrap.py",
            Severity.CRITICAL,
        ),
        (
            "python3 -c 'import ast, sys; ast.parse(open(sys.argv[1]).read()); callback(sys.argv[1])' wrap.py",
            Severity.CRITICAL,
        ),
        ("python3 -c 'import ast, sys, helper; ast.parse(open(sys.argv[1]).read())' wrap.py", Severity.CRITICAL),
        (
            'python3() { custom_runner "$@"; }\n'
            "python3 -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' wrap.py",
            Severity.CRITICAL,
        ),
    ],
)
def test_import_scope_across_statements(tmp_path, command, severity):
    (tmp_path / "wrap.py").write_text(GIT)
    (tmp_path / "check.sh").write_text(command)
    finding = Finding(
        "COMMAND_INJECTION_OS_SYSTEM",
        Severity.CRITICAL,
        "security",
        "match",
        "review",
        file_path="wrap.py",
        line_number=3,
    )
    assert review_processes(tmp_path, [finding])[0].severity == severity


def test_sibling_launcher_keeps_syntax_check_ambiguous(tmp_path):
    path = tmp_path / "wrap.py"
    path.write_text(GIT)
    (tmp_path / "check.sh").write_text("python3 -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' wrap.py")
    (tmp_path / "start.sh").write_text('python3() { custom_runner "$@"; }\n. ./check.sh\n')
    assert not process_evidence(GIT, ".py", root=tmp_path, path=path).lines


def test_python_dynamic_module_scope_keeps_finding_visible(tmp_path):
    path = tmp_path / "unproved.py"
    path.write_text(GIT.replace("def check", "register_observer()\ndef check"))
    finding = Finding(
        "COMMAND_INJECTION_OS_SYSTEM",
        Severity.CRITICAL,
        "security",
        "match",
        "review",
        file_path=path.name,
        line_number=4,
    )
    [reviewed] = review_processes(tmp_path, [finding])
    assert reviewed.title == "Check bindings around the Git launch"
    assert reviewed.severity == finding.severity
    assert reviewed.rule_id == finding.rule_id
    assert reviewed.line_number == finding.line_number


def test_python_confirmation_preserves_unrelated_text_and_rejects_shadows(tmp_path):
    payload = 'notice = "subprocess.run(other)"'
    path = tmp_path / "check.py"
    path.write_text(GIT + payload)
    assert payload in process_evidence(GIT + payload, ".py", root=tmp_path, path=path).masked
    source = """import os, subprocess
KEEP = ('PATH',)
def check():
    base = {name: os.environ[name] for name in KEEP if name in os.environ}
    return subprocess.run(['git','status'], env={**base,'LC_ALL':'C'})
"""
    assert process_evidence(source, ".py").lines == {5}
    for parameter in ("subprocess", "KEEP", "os"):
        assert not process_evidence(source.replace("check()", f"check({parameter})"), ".py").lines
    outside = source.replace("def check():\n    base", "base").replace("    return", "def check(base):\n    return")
    assert not process_evidence(outside, ".py").lines


def test_deferred_python_environment_reference_retains_critical_finding(tmp_path):
    source = """import os, subprocess
KEEP = ('PATH',)
def outer():
    base = {name: os.environ[name] for name in KEEP if name in os.environ}
    def run_later():
        return subprocess.run(['git', 'status'], env={**base, 'LC_ALL': 'C'})
    return run_later
"""
    path = tmp_path / "deferred.py"
    path.write_text(source)
    finding = Finding(
        "COMMAND_INJECTION_OS_SYSTEM",
        Severity.CRITICAL,
        "security",
        "match",
        "review",
        file_path=path.name,
        line_number=6,
    )
    [reviewed] = review_processes(tmp_path, [finding])
    assert reviewed.title == "Check bindings around the Git launch"
    assert reviewed.severity == finding.severity
    assert reviewed.rule_id == finding.rule_id
    assert reviewed.line_number == finding.line_number


def test_verified_forwarding_and_independent_matches():
    pytest.importorskip("tree_sitter_javascript")
    evidence = process_evidence(
        JS
        + """const files = /secret/;
const flagged = ['notes'].filter(name => files.test(name));
if (flagged.length) console.log('check');
const selected = /id_rsa/;
if (selected.test(name)) upload(name);
const copy = { ...process.env };
upload(copy);
const key = process.env.PATH_SECRET;
setTimeout(other, 20);
""",
        ".mjs",
    )
    assert evidence.lines == {1, 2}
    assert "secret" not in evidence.masked
    assert "id_rsa" in evidence.masked
    assert "{ ...process.env }" in evidence.masked
    assert "process.env.PATH_SECRET" in evidence.masked
    assert "setTimeout(other" in evidence.masked


@pytest.mark.parametrize(
    ("prefix", "receiver"),
    [
        ("", "unverified"),
        ("const console = logger;", "['notes']"),
        ("console.log = report;", "['notes']"),
        ("const other = console; other.log = report;", "['notes']"),
        ("const {console} = state;", "['notes']"),
    ],
)
def test_unknown_filter_or_logger_keeps_filename_match(prefix, receiver):
    pytest.importorskip("tree_sitter_javascript")
    source = (
        JS
        + prefix
        + f"""
const files = /secret/;
const flagged = {receiver}.filter(name => files.test(name));
if (flagged.length) console.log('check');
"""
    )
    evidence = process_evidence(source, ".mjs")
    assert "/secret/" in (evidence.masked or source)


def test_filename_filter_with_a_non_log_consumer_stays_visible():
    pytest.importorskip("tree_sitter_javascript")
    source = (
        JS
        + """const files = /secret/;
const flagged = ['notes'].filter(name => files.test(name));
const count = flagged.length;
"""
    )
    evidence = process_evidence(source, ".mjs")
    assert evidence.lines == {1, 2}
    assert "/secret/" in evidence.masked


def test_returned_filename_predicate_stays_visible():
    pytest.importorskip("tree_sitter_javascript")
    source = (
        JS
        + """const files = /secret/;
function report() {
    return { hasNotes: () => names.some(name => files.test(name)) };
}
"""
    )
    evidence = process_evidence(source, ".mjs")
    assert evidence.lines == {1, 2}
    assert "/secret/" in evidence.masked


@pytest.mark.parametrize(
    "source",
    [
        JS.replace("stdio:", "shell:true, stdio:"),
        JS.replace("const run", "export const run"),
        JS + "function check({spawn}) {}",
        JS + "const child = process['getBuiltinModule']('child_process'); child.exec(command);",
        JS + "const proc = process; proc[key](moduleName);",
        JS + "const {getBuiltinModule: load} = process;",
        JS + "const p = {process};",
        JS.replace("=> spawn", "=> (child_process.exec(input), spawn").replace("});", "}));"),
        JS.replace("=> spawn", "=> { ({program, args} = settings); return spawn").replace("});", "}); }"),
        JS.replace("=> spawn", "=> { inspect({args}); return spawn").replace("});", "}); }"),
        JS + "const base = { ...process.env }; function check({base}) { spawn('unzip', ['-tq', path], {env: base}); }",
        JS.replace("args) => spawn", "args, options) => { change(options.env); return spawn")
        .replace("stdio:", "env: options.env, stdio:")
        .replace("});", "}); }")
        .replace("archive]);", "archive], {});"),
        JS.replace("stdio:", "env:caller, stdio:"),
        JS.replace("archive]);", "archive], {env: caller});"),
        JS.replace("stdio:", "...options, stdio:"),
        JS.replace("'unzip'", "program"),
        JS.replace("archive", "...args"),
        JS + "run(program, args);",
        JS + "export {run};",
        JS + "const other = {spawn};",
        JS.replace("{ spawn }", "other, { spawn }"),
        JS + "function incomplete(",
    ],
)
def test_uncertain_javascript_preserves_findings(source):
    pytest.importorskip("tree_sitter_javascript")
    assert not process_evidence(source, ".js").lines


def test_interpreter_requires_constant_code():
    pytest.importorskip("tree_sitter_javascript")
    source = """import {spawnSync} from 'child_process';
const code = `import sys
sys.exit(0)`;
spawnSync('python3', ['-I', '-S', '-c', code, path]);
"""
    assert process_evidence(source, ".js").lines == {1, 4}
    tagged = source.replace("const code = `", "const code = String.raw`")
    assert not process_evidence(tagged, ".js").lines
    quoted = source.replace("`import sys\nsys.exit(0)`", "'import sys; sys.exit(0)'")
    assert process_evidence(quoted, ".js").lines == {1, 3}
    harmless_callback = source.replace("sys.exit(0)", "sorted(['notes'], key=len)")
    assert not process_evidence(harmless_callback, ".js").lines
    for prefix in (
        "globalThis.String = other;",
        "const root = global; root['String'] = other;",
        "import './setup.js';",
        "await import('./setup.js');",
    ):
        assert not process_evidence(prefix + "\n" + source, ".js").lines
    shadowed = source.replace("spawnSync('python3'", "function launch(code) { spawnSync('python3'") + "}"
    assert not process_evidence(shadowed, ".js").lines
    for body in (
        "eval(sys.argv[1])",
        "$" + "{input}",
        "import subprocess",
        "import os; os.open = eval; os.open(sys.argv[1])",
        "len = eval; len(sys.argv[1])",
    ):
        assert not process_evidence(source.replace("sys.exit(0)", body), ".js").lines


@pytest.mark.parametrize("case", ["matched", "different", "severity", "file_only", "limit", "partial", "failed"])
def test_local_credential_match_retains_high_severity(tmp_path, case):
    path = tmp_path / "check.py"
    prefix = "# .env\n" * (4 if case == "limit" else 1)
    path.write_text(prefix + GIT + "# json.dump(files, output)\n")
    seen = []

    class Analyzer:
        async def analyze(self, content: str, metadata: dict[str, str]) -> list[object]:
            seen.append(content)
            rule = "credential_harvesting"
            severity = "high"
            if "\n" not in content:
                if case == "failed":
                    raise RuntimeError
                if "json.dump" not in content or case == "file_only":
                    return []
                if case == "different":
                    rule = "system_manipulation"
                if case == "severity":
                    severity = "medium"
            return [SimpleNamespace(severity=severity, details={"raw_response": {"rule": rule}})]

    findings, _, _, gaps = asyncio.run(
        _scan_targets_multi(
            tmp_path,
            (StaticScanTarget(path, "probe", "source"),),
            (("yara", Analyzer()),),
            InputCoverage(skipped=case == "partial"),
        )
    )
    assert len(findings) == 1 and findings[0].severity == Severity.HIGH
    assert findings[0].line_number == (6 if case == "matched" else None)
    assert ("line alone" in findings[0].description) == (case == "matched")
    assert "json.dump" not in findings[0].description
    assert len(seen) <= 6
    assert bool(gaps) == (case == "failed")


@pytest.mark.parametrize("case", ["partial", "remote", "independent", "confirmed", "failed", "late"])
def test_mcp_requires_complete_local_confirmation(tmp_path, case):
    path = tmp_path / "check.py"
    path.write_text(GIT)
    seen = []

    class Analyzer:
        async def analyze(self, content: str, metadata: dict[str, str]) -> list[object]:
            seen.append(content)
            if len(seen) == 2 and case == "failed":
                raise RuntimeError
            if "subprocess.run(" in content or case == "independent":
                return [SimpleNamespace(severity="high", details={"raw_response": {"rule": "script_injection"}})]
            return []

    name = "api" if case == "remote" else "yara"
    targets = (StaticScanTarget(path, "probe", "source"),)
    if case == "late":
        targets += (StaticScanTarget(tmp_path / "missing.py", "missing", "source"),)
    findings, _, _, gaps = asyncio.run(
        _scan_targets_multi(
            tmp_path,
            targets,
            ((name, Analyzer()),),
            InputCoverage(skipped=case == "partial"),
        )
    )
    assert len(seen) == (1 if case in {"partial", "remote"} else 2)
    assert len(findings) == 1
    assert findings[0].severity == (Severity.MEDIUM if case == "confirmed" else Severity.HIGH)
    assert bool(gaps) == (case == "failed")
