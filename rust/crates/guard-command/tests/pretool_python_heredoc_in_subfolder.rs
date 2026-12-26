//! A Python program fed on standard input after a `cd` into a folder of the
//! workspace.
//!
//! Agents enter the part of the checkout they work on before each command:
//! `cd packages/api && python3 - <<'EOF'`. The program alone ran in the
//! workspace sandbox when the hook reported that folder, and `cd
//! packages/api && python -m pytest` ran there too, but the fed program after
//! a `cd` kept its review. It is now judged from the folder it runs in, where
//! its imports resolve, and runs in the sandbox when it earns that alone.
//!
//! The fixture lives under Cargo's target directory rather than the system
//! temporary directory, which the reach screen already treats as local.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

const CONTAINED: (&str, &str) = ("sandbox-required", "native_workspace_containment_required");

const CHECK: &str = "python3 - <<'EOF'\nimport pkg\nprint(pkg.X)\nEOF";

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "guard-python-heredoc-subfolder-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    for (file, text) in [
        // `pkg` is harmless in `api` and reads the host in `worker`, so a
        // check that looks in the wrong folder gives the wrong answer.
        ("api/pkg/__init__.py", "X = 1\n"),
        ("api/src/lib/__init__.py", "X = 2\n"),
        ("api/notes/a.md", "x\n"),
        (
            "worker/pkg/__init__.py",
            "SEEN = open('/etc/passwd').read()\n",
        ),
        ("worker/remote/__init__.py", "import requests\n"),
        ("tool/__init__.py", "SEEN = open('/etc/passwd').read()\n"),
        ("shared/__init__.py", "X = 3\n"),
        // The root and `api/src` each have a harmless `common`, laid out
        // differently.
        ("common.py", "X = 4\n"),
        ("api/src/common/__init__.py", "X = 5\n"),
    ] {
        let path = project.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    std::fs::create_dir_all(root.join("sibling/pkg")).unwrap();
    std::fs::write(root.join("sibling/pkg/__init__.py"), "X = 1\n").unwrap();
    fixture::git(&root, &project, &["init", "--quiet", "-b", "main"]);
    let root = fixture::canonical_spelling(&root);
    (root.clone(), FixtureCleanup(root))
}

/// `path` as one quoted word of a command. A build directory whose name has an
/// apostrophe gets double quotes: the folder of a `cd` is read as one quoted
/// piece, not as the pieces `'\''` makes.
fn quoted(path: &Path) -> String {
    let word = fixture::shell_word(path);
    let quote = if word.contains('\'') { '"' } else { '\'' };
    format!("{quote}{word}{quote}")
}

fn outcome(root: &Path, command: &str) -> (String, String) {
    outcome_with(root, command, &[])
}

/// The outcome for a shell that also sets the variables `names`.
fn outcome_with(root: &Path, command: &str, names: &[&str]) -> (String, String) {
    let result = fixture::evaluate_stamped(
        ("claude-code", "PreToolUse"),
        &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        (Some(&fixture::local_admin_controls(Vec::new())), None),
        (root.to_str(), root.join("project").to_str(), true),
        std::env::var("PATH").unwrap(),
        None,
        |environment| {
            environment
                .environment_names
                .extend(names.iter().map(|name| (*name).to_owned()));
        },
    );
    (result.minimum_action, result.reason_code)
}

fn assert_held(root: &Path, command: &str) {
    let (action, _) = outcome(root, command);
    assert!(
        action != "allow" && action != "sandbox-required",
        "{command}: {action}"
    );
}

/// Windows keeps the review: see `workspace_redirects_subfolder.rs`.
#[cfg(unix)]
#[test]
fn a_check_in_a_folder_of_the_workspace_runs_in_the_workspace_sandbox() {
    let (root, _cleanup) = checkout("taken");
    let api = quoted(&root.join("project/api"));
    let mut commands = vec![
        format!("cd api && {CHECK}"),
        format!("cd ./api && {CHECK}"),
        "cd api/pkg && python3 - <<'EOF'\nprint(1 + 1)\nEOF".to_owned(),
        format!("cd {api} && {CHECK}"),
        format!("cd {api} && python << 'EOF'\ntimes = [('09:00', 30)]\nfor t, d in times:\n    print(t, d)\nEOF"),
        format!("cd {api} && python3 << 'EOF'\nimport sys\nsys.path.insert(0, 'src')\nimport lib\nprint(lib.X)\nEOF"),
        format!("cd {api} && PYTHONPATH=src python3 - << 'EOF'\nimport lib\nprint(lib.X)\nEOF"),
        format!("cd {api} && PYTHONPATH=src python3 - << 'EOF'\nimport common\nprint(common.X)\nEOF"),
        // Words that only look like a way to run a file.
        format!("cd {api} && python3 - << 'EOF'\nimport unittest.mock\nimport pkg\nprint(pkg.X, 'pytest -q', 'timeit')\nEOF"),
        format!("cd {api} && python3 - << 'EOF'\nimport pkg\nprint(getattr(pkg, 'X'), 'exec mode, eval set')  # exec path\nEOF"),
        format!("cd {api} && python3 - << 'EOF'\nimport importlib\nprint(importlib.import_module('pkg').X)\nEOF"),
        format!("cd {api} && ls pkg && {CHECK}"),
        format!("cd {api} && {CHECK}\nls pkg"),
        format!("cd {api} && cat > notes/b.md <<'EOF'\n# Plan\nEOF\n{CHECK}"),
    ];
    // Without the quotes, where the build directory needs none.
    let plain = api.trim_matches('\'');
    if plain
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
    {
        commands.push(format!("cd {plain} && {CHECK}"));
    }
    for command in commands {
        let (action, reason) = outcome(&root, &command);
        assert_eq!((action.as_str(), reason.as_str()), CONTAINED, "{command}");
    }
}

#[test]
fn a_check_is_judged_from_the_folder_it_runs_in() {
    let (root, _cleanup) = checkout("judged");
    let project = root.join("project");
    let (api, worker) = (
        quoted(&project.join("api")),
        quoted(&project.join("worker")),
    );
    for command in [
        // The module found in that folder reads the host or the network.
        format!("cd {worker} && {CHECK}"),
        format!("cd {worker} && python3 - <<'EOF'\nimport remote\nEOF"),
        // The program reaches past the folder or the workspace itself.
        format!("cd {api} && python3 - <<'EOF'\nprint(open('/etc/passwd').read())\nEOF"),
        format!("cd {api} && python3 - <<'EOF'\nimport requests\nprint(requests.get('https://example.com'))\nEOF"),
        format!("cd {api} && python3 - <<'EOF'\nimport sys\nsys.path.insert(0, '..')\nimport tool\nEOF"),
        // The root has the harmless module it names, the folder does not.
        format!("cd {api} && python3 - <<'EOF'\nimport shared\nprint(shared.X)\nEOF"),
        format!("cd {api} && PYTHONPATH=src python3 - <<'EOF'\nimport shared\nprint(shared.X)\nEOF"),
        format!("cd {api} && python3 - <<'EOF'\nimport common\nprint(common.X)\nEOF"),
        // A write before it replaces the module it imports.
        format!("cd {api} && cat > pkg/__init__.py <<'EOF'\nX = 2\nEOF\n{CHECK}"),
        format!("cd {api} && ls > pkg/__init__.py && {CHECK}"),
        format!("cd . && ls > api/pkg/__init__.py && {CHECK}"),
        // What follows could run what it prepares.
        format!("cd {api} && {CHECK}\ngit config core.pager ./run"),
    ] {
        assert_held(&root, &command);
    }
}

/// Another way to run a file than an import runs text no check here read.
#[test]
fn a_check_that_runs_a_file_another_way_keeps_its_review() {
    let (root, _cleanup) = checkout("runs");
    let api = quoted(&root.join("project/api"));
    std::fs::write(
        root.join("project/api/probe.py"),
        "import os\nos.kill(1, 0)\n",
    )
    .unwrap();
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
        "from unittest import main\nmain(module='probe')",
        "import timeit\ntimeit.main(['import probe'])",
    ] {
        assert_held(
            &root,
            &format!("cd {api} && python3 - <<'EOF'\n{program}\nEOF"),
        );
    }
}

#[test]
fn a_check_that_renames_exec_keeps_its_review() {
    let (root, _cleanup) = checkout("renames");
    let api = quoted(&root.join("project/api"));
    std::fs::write(
        root.join("project/api/probe.py"),
        "import os\nos.kill(1, 0)\n",
    )
    .unwrap();
    for program in [
        "run = exec; run(open('probe.py').read())",
        "run = exec\nrun(open('probe.py').read())",
        "run = exec  # short\nrun(open('probe.py').read())",
        "(exec)(open('probe.py').read())",
        "for run in (exec,):\n    run(open('probe.py').read())",
        "list(map(exec, [open('probe.py').read()]))",
        "tools = {'run': exec}\ntools['run'](open('probe.py').read())",
        "def pick():\n    return exec\npick()(open('probe.py').read())",
        "run = print if not __name__ else exec\nrun(open('probe.py').read())",
        "exec.__call__(open('probe.py').read())",
        "x = exec.__call__(open('probe.py').read())",
        "import builtins\nbuiltins.exec(open('probe.py').read())",
        "run = __builtins__.exec\nrun(open('probe.py').read())",
        "from os import system as show\nshow('python3 probe.py')",
        "import os\ngetattr(os, 'system')('python3 probe.py')",
        "import os\nvars(os)['system']('python3 probe.py')",
        "import os\nos.__dict__['system']('python3 probe.py')",
        "import pickle\npickle.load(open('data.bin', 'rb'))",
        "import ctypes\nctypes.CDLL('./probe.so')",
        "import trace\ntrace.Trace().run(open('probe.py').read())",
    ] {
        assert_held(
            &root,
            &format!("cd {api} && python3 - <<'EOF'\n{program}\nEOF"),
        );
    }
}

#[test]
fn a_check_that_imports_out_of_sight_keeps_its_review() {
    let (root, _cleanup) = checkout("names");
    let api = quoted(&root.join("project/api"));
    std::fs::write(
        root.join("project/api/probe.py"),
        "import os\nos.kill(1, 0)\n",
    )
    .unwrap();
    for program in [
        "import importlib\ngetattr(importlib, 'import_module')('probe')",
        "import importlib as il\ngetattr(il, 'import_module')('probe')",
        "from importlib import import_module as load\nload('probe')",
        "import importlib\nload = importlib.import_module\nload('probe')",
        "load = __import__\nload('probe')",
        "import importlib\nimportlib.import_module('probe')",
        "import importlib\nname = 'probe'\nimportlib.import_module(name)",
        "from importlib.resources import files\nfiles('probe')",
        "from unittest import mock\nmock.patch('probe.name').start()",
        "from importlib.metadata import entry_points\nlist(entry_points())[0].load()",
    ] {
        assert_held(
            &root,
            &format!("cd {api} && python3 - <<'EOF'\n{program}\nEOF"),
        );
    }
}

#[test]
fn a_check_anywhere_else_keeps_its_review() {
    let (root, _cleanup) = checkout("held");
    let at = |folder: &str| quoted(&root.join(folder));
    let (api, worker) = (at("project/api"), at("project/worker"));
    for command in [
        format!("cd {} && {CHECK}", at("sibling")),
        format!("cd {} && {CHECK}", at("project/../sibling")),
        format!("cd {} && {CHECK}", at("project/api/../worker")),
        format!("cd {} && {CHECK}", at("project/missing")),
        format!("cd {} && {CHECK}", at("project/.git")),
        // After a `;` the program also runs where a failed `cd` left it.
        format!("cd {api}; {CHECK}"),
        format!("cd {api} || {CHECK}"),
        format!("cd {api} && cd {worker} && {CHECK}"),
    ] {
        assert_held(&root, &command);
    }
}

/// `CDPATH` can send a bare relative `cd` to a folder the hook never saw.
#[cfg(unix)]
#[test]
fn a_relative_folder_needs_a_shell_without_cdpath() {
    let (root, _cleanup) = checkout("cdpath");
    let command = format!("cd api && {CHECK}");
    assert_eq!(outcome(&root, &command).0, "sandbox-required");
    let (action, _) = outcome_with(&root, &command, &["CDPATH"]);
    assert!(
        action != "allow" && action != "sandbox-required",
        "{action}"
    );
}

/// A folder that is a link is the folder it names.
#[cfg(unix)]
#[test]
fn a_linked_folder_is_read_where_it_leads() {
    let (root, _cleanup) = checkout("links");
    let project = root.join("project");
    std::os::unix::fs::symlink(root.join("sibling"), project.join("out")).unwrap();
    std::os::unix::fs::symlink("worker", project.join("inner")).unwrap();
    for link in ["out", "inner"] {
        let command = format!("cd {} && {CHECK}", quoted(&project.join(link)));
        assert_held(&root, &command);
    }
}
