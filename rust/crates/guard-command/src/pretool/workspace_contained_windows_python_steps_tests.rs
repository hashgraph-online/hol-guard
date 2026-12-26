//! What a program after a `cd` keeps its review for on Windows. The programs
//! are those `tests/pretool_python_heredoc_in_subfolder.rs` holds elsewhere.

use super::windows_python_steps_keep_review;
use std::path::Path;

struct Fixture {
    _temp: tempfile::TempDir,
    home: std::path::PathBuf,
}

fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    for (file, text) in [
        ("app/shared.py", "X = 1\n"),
        ("app/src/shared.py", "X = 1\n"),
        ("app/common.py", "X = 1\n"),
        ("app/api/pkg/__init__.py", "X = 1\n"),
        ("app/api/lib/helper.py", "X = 1\n"),
        ("app/api/probe.py", "import os\nos.kill(1, 0)\n"),
        (
            "app/worker/pkg/__init__.py",
            "print(open('/etc/passwd').read())\n",
        ),
        (
            "app/worker/remote.py",
            "import urllib.request\nurllib.request.urlopen('https://example.com')\n",
        ),
        ("other/tool.py", "X = 1\n"),
        ("other/common.py", "print(open('/etc/passwd').read())\n"),
    ] {
        let path = home.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    for root in ["app", "other"] {
        std::fs::create_dir_all(home.join(root).join(".git")).unwrap();
    }
    Fixture { _temp: temp, home }
}

fn spelled(path: &Path) -> String {
    let text = path.display().to_string();
    text.strip_prefix(r"\\?\")
        .unwrap_or(&text)
        .replace('\\', "/")
}

fn keeps(f: &Fixture, command: &str) -> bool {
    let app = f.home.join("app");
    let (home, cwd) = (spelled(&f.home), spelled(&app));
    let context = crate::pretool::PathContext {
        home_dir: Some(&home),
        cwd: Some(&cwd),
        ..Default::default()
    };
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .unwrap();
    let mut result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        "zcode",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": "true"}}),
        None,
        None,
        None,
        None,
    );
    let chain = crate::pretool::windows_workspace::split(command, &app, Some(&home))
        .unwrap_or_else(|| panic!("the planner reads {command}"));
    windows_python_steps_keep_review(&mut result, &model, &chain, context)
}

fn fed(setting: &str, program: &str) -> String {
    format!("{setting}python3 - <<'EOF'\n{program}\nEOF")
}

#[test]
fn an_ordinary_program_after_a_cd_is_not_held() {
    let f = fixture();
    let other = spelled(&f.home.join("other"));
    for command in [
        format!("cd api && {}", fed("", "import json\nprint(json.dumps(1))")),
        format!("cd api && {}", fed("", "import pkg\nprint(pkg.X)")),
        format!("cd api && {}", fed("PYTHONPATH=lib ", "import helper\nprint(helper.X)")),
        format!(
            "cd api && {}\nhead -2 probe.py",
            fed("", "from pathlib import Path\np = Path('note.md')\np.write_text('x')\nprint(p.read_text())")
        ),
        format!("cd {other} && {}", fed("", "import tool\nprint(tool.X)")),
    ] {
        assert!(!keeps(&f, &command), "{command}");
    }
}

#[test]
fn a_program_is_judged_from_the_folder_it_runs_in() {
    let f = fixture();
    let other = spelled(&f.home.join("other"));
    for command in [
        // The module found in that folder reads the host or the network.
        format!("cd worker && {}", fed("", "import pkg")),
        format!("cd worker && {}", fed("", "import remote")),
        format!("cd {other} && {}", fed("", "import common")),
        // The program reaches past the workspace itself.
        format!("cd api && {}", fed("", "print(open('../../other/note.txt').read())")),
        format!("cd api && {}", fed("", "import requests\nprint(requests.get('https://example.com'))")),
        format!("cd api && {}", fed("", "from pathlib import Path\nPath('../.git/config').write_text('[core]\\n\\thooksPath = /dev/null\\n')")),
        // The root has the harmless module it names, the folder does not.
        format!("cd api && {}", fed("", "import shared\nprint(shared.X)")),
        format!("cd api && {}", fed("PYTHONPATH=src ", "import shared\nprint(shared.X)")),
        format!("cd api && {}", fed("", "import common\nprint(common.X)")),
        // The same from the place a `cd` before other steps enters.
        format!("cd worker && echo start && {}\necho end", fed("", "import pkg")),
        format!("cd worker\n{}", fed("", "import pkg")),
    ] {
        assert!(keeps(&f, &command), "{command}");
    }
}

/// Another way to run a file than an import runs text no check here read.
#[test]
fn a_program_that_runs_a_file_another_way_keeps_its_review() {
    let f = fixture();
    for program in [
        "import probe",
        "import runpy\nrunpy.run_path('probe.py')",
        "import runpy\nrunpy.run_module('probe')",
        "from runpy import run_path as show\nshow('probe.py')",
        "import importlib.util as u\ns = u.spec_from_file_location('p', 'probe.py')\nm = u.module_from_spec(s)\ns.loader.exec_module(m)",
        "from importlib.machinery import SourceFileLoader\nSourceFileLoader('p', 'probe.py').load_module()",
        "import code\ncode.InteractiveInterpreter().runcode(open('probe.py').read())",
        "import pydoc\npydoc.importfile('probe.py')",
        "import subprocess, sys\nsubprocess.run([sys.executable, 'probe.py'])",
        "import os\nos.system('python3 probe.py')",
        "import os\nrun = os.system\nrun('python3 probe.py')",
        "import pytest\npytest.main(['probe.py'])",
        "import unittest\nunittest.main(module='probe')",
        "import timeit\ntimeit.main(['import probe'])",
        "run = exec\nrun(open('probe.py').read())",
        "import sys\nsys.path.insert(0, '..')\nimport tool",
    ] {
        let command = format!("cd api && {}", fed("", program));
        assert!(keeps(&f, &command), "{command}");
    }
}
