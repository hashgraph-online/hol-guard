"""A separate Python tool in a package does not decide how a fixed Git call is ranked."""

import pytest

from codex_plugin_scanner.integrations.process_evidence import review_processes
from codex_plugin_scanner.integrations.process_package import standalone_script
from codex_plugin_scanner.models import Finding, Severity

GIT = """import subprocess
def check(root, args):
    return subprocess.run(["git", "-C", root] + args, stdout=subprocess.PIPE)
check(folder, ["ls-files", "--error-unmatch", "--", name])
"""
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
    read('.', 'ls-tree', '-r', sys.argv[1])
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
        ("tool.py", "text = 'from wr' + 'ap import check'\nsubprocess.run([sys.executable, '-c', text])"),
        ("tool.py", "subprocess.run(['git', *sys.argv[1:]])"),
        ("tool.py", "subprocess.run(['git', 'ls-files'], shell=True)"),
        ("tool.py", "subprocess.run(['git', 'ls-files'], executable=sys.executable)"),
        ("tool.py", "read('.', '-c', 'alias.x=!python3 tool', 'x')"),
        ("tool.py", "read('.', *sys.argv[1:])"),
        ("tool.py", "launch = read"),
        ("tool.py", "launch = subprocess.run"),
        ("tool.py", "launch = subprocess"),
        ("tool.py", "import subprocess as launcher"),
        ("tool.py", "from subprocess import run"),
        ("tool.py", "from os import system as show"),
        ("tool.py", "from pathlib import os as files"),
        ("tool.py", "from json import _default_decoder as decoder"),
        ("tool.py", "from typing import get_type_hints as hints"),
        ("tool.py", "import os\nos.system(text)"),
        ("tool.py", "import os\nos.execvp(name, names)"),
        ("tool.py", "import os\nos.environ['PATH'] = name"),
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


@pytest.mark.parametrize("start", ["# coding: utf-7\n", "\r# coding: utf-7\r", "\r\n# coding: utf-7\r\n"])
def test_tool_with_another_source_encoding_keeps_git_finding_critical(tmp_path, start):
    (tmp_path / "wrap.py").write_text(GIT)
    (tmp_path / "tool.py").write_bytes((start + SEPARATE_TOOL).encode())
    assert _launch_severity(tmp_path, "wrap.py", 3) == Severity.CRITICAL


def test_script_named_like_a_standard_module_keeps_git_finding_critical(tmp_path):
    (tmp_path / "json.py").write_text(GIT)
    (tmp_path / "tool.py").write_text(SEPARATE_TOOL)
    assert _launch_severity(tmp_path, "json.py", 3) == Severity.CRITICAL


def test_separate_tools_count_only_where_asked_for(tmp_path):
    script = tmp_path / "wrap.py"
    script.write_text(GIT)
    assert standalone_script(tmp_path, script, GIT)
    (tmp_path / "tool.py").write_text(SEPARATE_TOOL)
    assert not standalone_script(tmp_path, script, GIT)
    assert standalone_script(tmp_path, script, GIT, separate_tools=True)
