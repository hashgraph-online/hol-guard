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
def test_uncertain_python_preserves_findings(source):
    assert not process_evidence(source, ".py").lines


def test_python_dynamic_module_scope_keeps_finding_visible(tmp_path):
    path = tmp_path / "unproved.py"
    path.write_text(GIT.replace("def check", "register_observer()\ndef check"))
    finding = Finding(
        "COMMAND_INJECTION_OS_SYSTEM", Severity.CRITICAL, "security", "match", "review",
        file_path=path.name, line_number=4,
    )
    assert review_processes(tmp_path, [finding]) == [finding]


def test_python_confirmation_preserves_unrelated_text_and_rejects_shadows():
    payload = 'notice = "subprocess.run(other)"'
    assert payload in process_evidence(GIT + payload, ".py").masked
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


def test_deferred_python_environment_reference_retains_original_finding(tmp_path):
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
    assert review_processes(tmp_path, [finding]) == [finding]


def test_verified_forwarding_and_independent_matches():
    pytest.importorskip("tree_sitter_javascript")
    evidence = process_evidence(
        JS
        + """const files = /secret/;
const flagged = names.filter(name => files.test(name));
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


def test_filename_filter_with_a_non_log_consumer_stays_visible():
    pytest.importorskip("tree_sitter_javascript")
    source = (
        JS
        + """const files = /secret/;
const flagged = names.filter(name => files.test(name));
const count = flagged.length;
"""
    )
    evidence = process_evidence(source, ".mjs")
    assert evidence.lines == {1, 2}
    assert "/secret/" in evidence.masked


def test_returned_filename_predicate_stays_visible():
    pytest.importorskip("tree_sitter_javascript")
    source = JS + """const files = /secret/;
function report() {
    return { hasNotes: () => names.some(name => files.test(name)) };
}
"""
    evidence = process_evidence(source, ".mjs")
    assert evidence.lines == {1, 2}
    assert "/secret/" in evidence.masked


@pytest.mark.parametrize(
    "source",
    [
        JS.replace("stdio:", "shell:true, stdio:"),
        JS.replace("const run", "export const run"),
        JS + "function check({spawn}) {}",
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


@pytest.mark.parametrize("case", ["partial", "remote", "independent", "confirmed", "failed", "late"])
def test_mcp_requires_complete_local_confirmation(tmp_path, case):
    path = tmp_path / "check.py"
    path.write_text(GIT)
    seen = []

    class Analyzer:
        async def analyze(self, content, metadata):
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
