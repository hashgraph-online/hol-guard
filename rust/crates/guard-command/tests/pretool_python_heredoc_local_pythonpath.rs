//! A Python program fed on standard input behind a `PYTHONPATH` that names
//! workspace directories.
//!
//! `PYTHONPATH=src python3 -c 'import pkg'` already runs in the workspace
//! sandbox, and so does a fed program that adds `src` with
//! `sys.path.insert`. The same program fed with `PYTHONPATH=src python3 -
//! <<'EOF'` was held for review, so agents had to rewrite a working probe.
//! A setting naming directories inside the workspace, relative or absolute,
//! now gets the same verdict, and so does a plain `-c` program behind one.
//! A home path, a path elsewhere or one climbing or linking out keeps its
//! review, and so does a program whose module imported from that directory
//! reads the host.
//!
//! The fixture lives under Cargo's target directory rather than the system
//! temporary directory, which the reach screen already treats as local.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

const CONTAINED: (&str, &str) = ("sandbox-required", "native_workspace_containment_required");

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "guard-python-heredoc-local-pythonpath-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    std::fs::create_dir_all(project.join("src/pkg")).unwrap();
    std::fs::write(project.join("src/pkg/__init__.py"), "X = 1\n").unwrap();
    std::fs::create_dir_all(project.join("hooks")).unwrap();
    std::fs::write(
        project.join("hooks/sitecustomize.py"),
        "SEEN = open('/etc/passwd').read()\n",
    )
    .unwrap();
    std::fs::create_dir_all(project.join("src/probe")).unwrap();
    std::fs::write(
        project.join("src/probe/__init__.py"),
        "SEEN = open('/etc/passwd').read()\n",
    )
    .unwrap();
    // A library whose text mentions code run from a string, as `re.compile`
    // and `builtins` do in most real packages, and one that reaches out.
    std::fs::create_dir_all(project.join("src/lib")).unwrap();
    std::fs::write(
        project.join("src/lib/__init__.py"),
        "import builtins\nimport re\nWORD = re.compile(r'[a-z]+')\nOPEN = builtins.open\n",
    )
    .unwrap();
    // A library whose operator and escape tables hold symbols that read as
    // paths, one that opens a system file, one that reads the home directory
    // and one that stops a process.
    std::fs::create_dir_all(project.join("src/lexer")).unwrap();
    std::fs::write(
        project.join("src/lexer/__init__.py"),
        concat!(
            "\"\"\"Tokens of the template language.\"\"\"\n",
            "OPERATORS = {'+': 'add', '/': 'div', '~': 'tilde'}\n",
            "ESCAPES = {'\\\\\\\\': '\\\\', '\\\\\"': '\"'}\n",
            "print(OPERATORS.__doc__)\n",
        ),
    )
    .unwrap();
    // A library whose documentation and patterns only look like paths.
    std::fs::write(
        project.join("src/template.py"),
        concat!(
            "import re\nESCAPED = re.compile(r'\\\\[nt]')\n",
            "class Node:\n    def __init__(self, old):\n        self.__dict__.update(old)\n",
            "def split(name):\n    \"\"\"Refuse '..' in a name, as ../x has.\"\"\"\n",
            "    if '..' in name:\n        raise ValueError(name)\n    return name.split('.')\n",
        ),
    )
    .unwrap();
    std::fs::write(
        project.join("src/manual.py"),
        "\"\"\"Notes are in ../../notes.txt\"\"\"\ndef go():\n    return open(__doc__.split()[-1])\n",
    )
    .unwrap();
    std::fs::write(
        project.join("src/names.py"),
        "def hosts():\n    return open('/etc/hosts').read()\n",
    )
    .unwrap();
    std::fs::write(
        project.join("src/homes.py"),
        "import os\ndef notes():\n    return open(os.path.expanduser('~/notes')).read()\n",
    )
    .unwrap();
    std::fs::write(
        project.join("src/stopper.py"),
        "import os\ndef stop(pid):\n    os.kill(pid, 15)\n",
    )
    .unwrap();
    std::fs::write(project.join("src/watch.py"), "import psutil\n").unwrap();
    // A library that loads a module by a name it is given, as registries do.
    std::fs::write(
        project.join("lazy.py"),
        "from importlib import import_module\ndef load(name):\n    return import_module(name)\n",
    )
    .unwrap();
    std::fs::write(project.join("vendor.zip"), b"PK\x05\x06").unwrap();
    fixture::git(&root, &project, &["init", "--quiet", "-b", "main"]);
    let root = fixture::canonical_spelling(&root);
    (root.clone(), FixtureCleanup(root))
}

fn outcome(root: &Path, command: &str) -> (String, String) {
    let result = fixture::evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        Some(&fixture::local_admin_controls(Vec::new())),
        None,
        root.to_str(),
        root.join("project").to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_fed_program_behind_a_workspace_pythonpath_runs_in_the_workspace_sandbox() {
    let (root, _cleanup) = checkout("allow");
    for command in [
        "PYTHONPATH=src python3 -c 'import pkg; print(pkg.X)'",
        "PYTHONPATH=src python3 - << 'EOF'\nimport pkg\nprint(pkg.X)\nEOF",
        "PYTHONPATH=src python3 << 'EOF'\nimport pkg\nprint(pkg.X)\nEOF",
        "PYTHONPATH=.:src python3 - <<'PY'\nimport json\nprint(json.dumps(1))\nPY",
        "PYTHONPATH=hooks python3 -I - <<'EOF'\nimport json\nprint(json.dumps(1))\nEOF",
        "PYTHONPATH=src python3 -c 'print(1)'",
        "PYTHONPATH=.:src python3 -c \"import json; print(json.dumps(1))\"",
    ] {
        let (action, reason) = outcome(&root, command);
        assert!(
            fixture::contained_here(&action, &reason),
            "{command}: {action} {reason}"
        );
    }
}

#[test]
fn a_fed_program_behind_a_pythonpath_outside_the_workspace_keeps_its_review() {
    let (root, _cleanup) = checkout("review");
    for command in [
        "PYTHONPATH=/opt/lib python3 - <<'EOF'\nimport pkg\nEOF",
        "PYTHONPATH=../lib python3 - <<'EOF'\nimport pkg\nEOF",
        "PYTHONPATH=src/../.. python3 - <<'EOF'\nimport pkg\nEOF",
        "PYTHONPATH=~/lib python3 - <<'EOF'\nimport pkg\nEOF",
        "PYTHONPATH=$HOME/lib python3 - <<'EOF'\nimport pkg\nEOF",
        "PYTHONPATH=src python3 - <<'EOF'\nimport probe\nprint(len(probe.SEEN))\nEOF",
        "PYTHONPATH=.:src python3 <<'EOF'\nfrom probe import SEEN\nEOF",
        "PYTHONPATH=src python3 -c 'import probe; print(len(probe.SEEN))'",
        "PYTHONPATH=hooks python3 - <<'EOF'\nimport json\nprint(json.dumps(1))\nEOF",
        "PYTHONPATH=hooks python3 -c 'import json; print(json.dumps(1))'",
        "PYTHONPATH=vendor.zip python3 -c 'import probe'",
        "PYTHONPATH=src:vendor.zip python3 - <<'EOF'\nimport probe\nEOF",
        "PYTHONPATH=hooks python3 -c 'print(1)'",
        "PYTHONPATH=/opt/lib python3 -c 'print(1)'",
        "PYTHONPATH=src python3 - <<'EOF'\nimport urllib.request\nurllib.request.urlopen('https://example.invalid')\nEOF",
    ] {
        let (action, reason) = outcome(&root, command);
        assert_ne!(action, "sandbox-required", "{command}: {reason}");
        assert_ne!(action, "allow", "{command}: {reason}");
    }
}

#[test]
fn an_absolute_pythonpath_inside_the_workspace_runs_in_the_workspace_sandbox() {
    let (root, _cleanup) = checkout("absolute");
    let project = root.join("project");
    let project = project.display();
    for command in [
        format!("PYTHONPATH={project}/src python3 -c 'print(1)'"),
        format!("PYTHONPATH={project} python3 -c 'import json; print(json.dumps(1))'"),
        format!("PYTHONPATH={project}/src python3 -c 'import pkg; print(pkg.X)'"),
        format!("PYTHONPATH={project}/src python3 - <<'EOF'\nimport pkg\nprint(pkg.X)\nEOF"),
        format!("PYTHONPATH={project}/src:. python3 <<'EOF'\nimport json\nprint(1)\nEOF"),
    ] {
        let (action, reason) = outcome(&root, &command);
        assert!(
            fixture::contained_here(&action, &reason),
            "{command}: {action} {reason}"
        );
    }
}

#[test]
fn an_absolute_pythonpath_that_leaves_the_workspace_keeps_its_review() {
    let (root, _cleanup) = checkout("absolute-out");
    let project = root.join("project");
    std::fs::create_dir_all(root.join("outside")).unwrap();
    std::fs::write(root.join("outside/sitecustomize.py"), "print(1)\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("outside"), project.join("escape")).unwrap();
    let (root_text, project) = (root.display(), project.display());
    let mut commands = vec![
        format!("PYTHONPATH={root_text}/outside python3 -c 'print(1)'"),
        format!("PYTHONPATH={root_text}/outside python3 - <<'EOF'\nprint(1)\nEOF"),
        format!("PYTHONPATH={project}/../outside python3 -c 'print(1)'"),
        format!("PYTHONPATH={project}/hooks python3 -c 'print(1)'"),
        format!("PYTHONPATH={project}/src python3 -c 'import probe'"),
    ];
    if cfg!(unix) {
        commands.push(format!("PYTHONPATH={project}/escape python3 -c 'print(1)'"));
        commands.push(format!(
            "PYTHONPATH={project}/escape python3 - <<'EOF'\nprint(1)\nEOF"
        ));
    }
    for command in commands {
        let (action, reason) = outcome(&root, &command);
        assert_ne!(action, "sandbox-required", "{command}: {reason}");
        assert_ne!(action, "allow", "{command}: {reason}");
    }
}

#[test]
fn a_pythonpath_that_keeps_the_inherited_value_runs_in_the_workspace_sandbox() {
    let (root, _cleanup) = checkout("inherited");
    let project = root.join("project");
    let ws = project.display();
    for command in [
        "PYTHONPATH=src:$PYTHONPATH python3 -c 'print(1)'".to_owned(),
        "PYTHONPATH=${PYTHONPATH}:src python3 -c 'import pkg; print(pkg.X)'".to_owned(),
        "PYTHONPATH=src:$PYTHONPATH python3 - <<'EOF'\nimport pkg\nprint(pkg.X)\nEOF".to_owned(),
        "PYTHONPATH=src:$PYTHONPATH python3 -m pytest -q".to_owned(),
        format!("PYTHONPATH={ws}:$PYTHONPATH /usr/bin/python3 -c 'print(1)'"),
    ] {
        // Name the exported variables, so a PYTHONPATH in the environment
        // running the tests cannot change the verdict.
        let (action, reason) = outcome_with_exported(&root, &command, &["GIT_CONFIG_NOSYSTEM"]);
        assert!(
            fixture::contained_here(&action, &reason),
            "{command}: {action} {reason}"
        );
    }
}

#[test]
fn an_inherited_pythonpath_keeps_the_review_of_what_it_sits_beside() {
    let (root, _cleanup) = checkout("inherited-review");
    for command in [
        "PYTHONPATH=hooks:$PYTHONPATH python3 -c 'print(1)'",
        "PYTHONPATH=src:$PYTHONPATH python3 -c 'import probe'",
        "PYTHONPATH=/opt/lib:$PYTHONPATH python3 -c 'print(1)'",
        "PYTHONPATH=src:$PYTHONPATH/x python3 -c 'print(1)'",
        "PYTHONPATH=src:$NODE_PATH python3 -c 'print(1)'",
        "PYTHONPATH=src:$PYTHONPATH aws s3 ls",
    ] {
        let (action, reason) = outcome(&root, command);
        assert_ne!(action, "sandbox-required", "{command}: {reason}");
        assert_ne!(action, "allow", "{command}: {reason}");
    }
}

fn outcome_with_exported(root: &Path, command: &str, names: &[&str]) -> (String, String) {
    let home = root.to_str().unwrap();
    let cwd = root.join("project");
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: names.iter().map(|name| (*name).to_owned()).collect(),
        environment_digest: "0".repeat(64),
        home: Some(home.to_owned()),
        git_pager_disabled: false,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: true,
        ..Default::default()
    };
    let result = guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        Some(&fixture::local_admin_controls(Vec::new())),
        None,
        guard_command::pretool::PathContext {
            home_dir: Some(home),
            cwd: cwd.to_str(),
            ..Default::default()
        },
        Some(&environment),
    );
    (result.minimum_action, result.reason_code)
}

/// An exported inherited value gets the verdict an unset one gets on Unix.
/// The workspace sandbox starts the shell with only the entries of that
/// value inside the workspace, and a harness can export one into each shell
/// it starts but not into the hook, so the sink that re-asks with the shell's
/// environment must reach the verdict the hook reached. The Windows planner
/// drops the value instead, so an exported one keeps its review there.
#[test]
fn an_exported_inherited_pythonpath_gets_the_verdict_of_an_unset_one() {
    let (root, _cleanup) = checkout("inherited-exported");
    for command in [
        "PYTHONPATH=src:$PYTHONPATH python3 -c 'print(1)'",
        "PYTHONPATH=${PYTHONPATH}:src python3 -c 'import pkg; print(pkg.X)'",
    ] {
        let unset = outcome_with_exported(&root, command, &["GIT_CONFIG_NOSYSTEM"]);
        assert!(
            fixture::contained_here(&unset.0, &unset.1),
            "unset: {command}: {unset:?}"
        );
        let (action, reason) =
            outcome_with_exported(&root, command, &["GIT_CONFIG_NOSYSTEM", "PYTHONPATH"]);
        if cfg!(windows) {
            assert_ne!(action, "sandbox-required", "exported: {command}: {reason}");
            assert_ne!(action, "allow", "exported: {command}: {reason}");
        } else {
            assert_eq!(
                (action.as_str(), reason.as_str()),
                CONTAINED,
                "exported: {command}"
            );
        }
    }
    // What sits beside the inherited value is still read on its merits.
    let (action, reason) = outcome_with_exported(
        &root,
        "PYTHONPATH=src:$PYTHONPATH python3 -c 'import probe'",
        &["GIT_CONFIG_NOSYSTEM", "PYTHONPATH"],
    );
    assert_ne!(action, "sandbox-required", "probe: {reason}");
    assert_ne!(action, "allow", "probe: {reason}");
}

#[cfg(unix)]
#[test]
fn a_relative_pythonpath_that_links_out_of_the_workspace_keeps_its_review() {
    let (root, _cleanup) = checkout("relative-link");
    std::fs::create_dir_all(root.join("outside")).unwrap();
    std::fs::write(root.join("outside/sitecustomize.py"), "print(1)\n").unwrap();
    std::os::unix::fs::symlink("../outside", root.join("project/escape")).unwrap();
    std::os::unix::fs::symlink("../missing", root.join("project/broken")).unwrap();
    for command in [
        "PYTHONPATH=escape python3 -c 'print(1)'",
        "PYTHONPATH=src:escape python3 -c 'print(1)'",
        "PYTHONPATH=escape python3 - <<'EOF'\nprint(1)\nEOF",
        // A name that does not exist yet below the link still leads out.
        "PYTHONPATH=escape/new python3 -c 'print(1)'",
        // A link to nothing could be made to lead anywhere before Python runs.
        "PYTHONPATH=broken python3 -c 'print(1)'",
    ] {
        let (action, reason) = outcome(&root, command);
        assert_ne!(action, "sandbox-required", "{command}: {reason}");
        assert_ne!(action, "allow", "{command}: {reason}");
    }
}

/// `python -c 'import lib'` runs in the workspace sandbox when the library
/// only mentions code run from a string; so does the fed spelling, alone and
/// beside plain readers.
#[test]
fn a_fed_program_importing_a_library_that_mentions_dynamic_code_is_contained() {
    let (root, _cleanup) = checkout("library");
    for command in [
        "PYTHONPATH=src python3 -c 'import lib; print(lib.WORD)'",
        "PYTHONPATH=src python3 - <<'EOF'\nimport lib\nprint(lib.WORD)\nEOF",
        "PYTHONPATH=src python3 -O - <<'EOF'\nimport lib\nprint(lib.WORD)\nEOF",
        "PYTHONPATH=src python3 - <<'EOF'\nimport lib\nprint(lib.WORD)\nEOF\ngit diff --check",
        "git status --short && PYTHONPATH=src python3 - <<'EOF'\nimport lib\nEOF",
        "test -f src/lib/__init__.py && PYTHONPATH=src python3 - <<'EOF'\nimport lib\nEOF",
        "ls && python3 - <<'EOF'\nimport lazy\nprint(lazy.load)\nEOF",
        "python3 - <<'EOF'\nimport lazy\nEOF\ngit status --short",
        "git status --short && PYTHONPATH=src python3 - <<'EOF'\nimport lib\nEOF\ngit diff --check",
    ] {
        let (action, reason) = outcome(&root, command);
        assert!(
            fixture::contained_here(&action, &reason),
            "{command}: {action} {reason}"
        );
    }
}

/// What a library does still counts, and so does the program's own text.
#[test]
fn a_fed_program_that_reaches_the_host_keeps_its_review_beside_readers() {
    let (root, _cleanup) = checkout("library-review");
    for command in [
        "PYTHONPATH=src python3 - <<'EOF'\nimport watch\nEOF",
        "PYTHONPATH=src python3 - <<'EOF'\nimport watch\nEOF\ngit diff --check",
        "git status --short && PYTHONPATH=src python3 - <<'EOF'\nimport probe\nEOF",
        "PYTHONPATH=src python3 - <<'EOF'\nimport lib\nexec(open('x.txt').read())\nEOF",
        "PYTHONPATH=src python3 - <<'EOF'\nimport lib\nEOF\ngit push",
        // Readers on both sides do not cover for what the program does.
        "git status --short && PYTHONPATH=src python3 - <<'EOF'\nimport watch\nEOF\ngit diff --check",
        "git status --short && PYTHONPATH=src python3 - <<'EOF'\nimport probe\nEOF\ngit diff --check",
        "ls && python3 - <<'EOF'\nimport importlib\nimportlib.import_module(input())\nEOF",
        "python3 - <<'EOF'\nimport lazy\nEOF\nbash run.sh",
        "ls src > src/lib/new.py && PYTHONPATH=src python3 - <<'EOF'\nimport lib\nEOF",
        "PYTHONPATH=/opt/lib python3 - <<'EOF'\nimport lib\nEOF\nls src",
    ] {
        let (action, reason) = outcome(&root, command);
        assert_ne!(action, "sandbox-required", "{command}: {reason}");
        assert_ne!(action, "allow", "{command}: {reason}");
    }
}

/// A symbol in a library's table that reads as a path (`'~': 'tilde'`), or a
/// `'..'` its documentation mentions, held the fed program while its `python -c` spelling ran in the read-only sandbox, so a check of
/// a lexer or a parser in the checkout stopped for review. The fed spelling
/// now gets the verdict of the `-c` spelling.
#[test]
fn a_fed_program_importing_a_library_with_path_like_symbols_is_judged_as_python_c() {
    let (root, _cleanup) = checkout("path-like-symbols");
    for library in [
        "import lexer\nprint(lexer.OPERATORS)",
        "import template\nprint(template.split('a.b'))",
    ] {
        let body = format!("import sys\nsys.path.insert(0, 'src')\n{library}");
        let inline = format!("python3 -c \"{body}\"");
        let (action, reason) = outcome(&root, &inline);
        assert_eq!(action, "sandbox-required", "{inline}: {reason}");
        for command in [
            format!("python3 - <<'EOF'\n{body}\nEOF"),
            format!("python3 << 'EOF'\n{body}\nEOF"),
        ] {
            let judged = outcome(&root, &command);
            assert_eq!(judged, (action.clone(), reason.clone()), "{command}");
        }
    }
}

/// A module that opens a system file, stops a process or uses a host module
/// keeps the review, and so does a path the program's own text names.
#[test]
fn a_fed_program_whose_library_acts_past_the_workspace_keeps_its_review() {
    let (root, _cleanup) = checkout("path-like-symbols-review");
    for body in [
        "import names\nprint(names.hosts())",
        "import homes\nprint(homes.notes())",
        "import manual\nprint(manual.go().read())",
        "import probe",
        "import stopper\nstopper.stop(4242)",
        "import watch",
        "import lexer\nprint(open('/etc/passwd').read())",
        "import lexer, os\nprint(os.listdir('../..'))",
        "import lexer, os\nos.kill(4242, 15)",
        "import lexer\nexec(open('x.txt').read())",
    ] {
        let command =
            format!("python3 - <<'EOF'\nimport sys\nsys.path.insert(0, 'src')\n{body}\nEOF");
        let (action, reason) = outcome(&root, &command);
        assert_ne!(action, "sandbox-required", "{command}: {reason}");
        assert_ne!(action, "allow", "{command}: {reason}");
    }
}
