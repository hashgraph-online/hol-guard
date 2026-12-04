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
    std::fs::write(project.join("vendor.zip"), b"PK\x05\x06").unwrap();
    std::fs::create_dir_all(project.join("dynpkg")).unwrap();
    std::fs::write(
        project.join("dynpkg/__init__.py"),
        "def load(name):\n    return __import__(name)\n",
    )
    .unwrap();
    std::fs::write(
        project.join("killer.py"),
        "import os\n\ndef stop(pid):\n    os.kill(pid, 0)\n",
    )
    .unwrap();
    std::fs::write(
        project.join("runner.py"),
        "def run(source):\n    exec(source)\n",
    )
    .unwrap();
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
        assert_eq!((action.as_str(), reason.as_str()), CONTAINED, "{command}");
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
        assert_eq!((action.as_str(), reason.as_str()), CONTAINED, "{command}");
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
        assert_eq!((action.as_str(), reason.as_str()), CONTAINED, "{command}");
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

/// The inherited value is only read as the working directory when the session
/// leaves it unset. An exported value Guard never saw may name a directory the
/// sandbox launcher refuses, so the command keeps its review.
#[test]
fn an_exported_inherited_pythonpath_keeps_the_review() {
    let (root, _cleanup) = checkout("inherited-exported");
    let command = "PYTHONPATH=src:$PYTHONPATH python3 -c 'print(1)'";
    let unset = outcome_with_exported(&root, command, &["GIT_CONFIG_NOSYSTEM"]);
    assert_eq!((unset.0.as_str(), unset.1.as_str()), CONTAINED, "unset");
    let (action, reason) =
        outcome_with_exported(&root, command, &["GIT_CONFIG_NOSYSTEM", "PYTHONPATH"]);
    assert_ne!(action, "sandbox-required", "exported: {reason}");
    assert_ne!(action, "allow", "exported: {reason}");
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

/// A project module a fed program imports skips only the computed-code
/// check: library code that loads modules by name no longer sends a plain
/// import to review. The fed text itself is still held to the full bar, and
/// a workspace module that signals a process, or a module read from outside
/// the workspace, still keeps the review.
#[test]
fn a_fed_program_importing_workspace_modules_runs_in_the_workspace_sandbox() {
    let (root, _cleanup) = checkout("workspace-modules");
    for command in [
        "python3 - <<'EOF'\nimport dynpkg\nprint(dynpkg.load('json'))\nEOF",
        "python3 << 'EOF'\nimport dynpkg\nprint(dynpkg.load('json').dumps([1]))\nEOF",
    ] {
        let (action, reason) = outcome(&root, command);
        assert_eq!((action.as_str(), reason.as_str()), CONTAINED, "{command}");
    }
    std::fs::create_dir_all(root.join("outside")).unwrap();
    std::fs::write(
        root.join("outside/outkiller.py"),
        "import os\n\ndef stop(pid):\n    os.kill(pid, 0)\n",
    )
    .unwrap();
    let outside = root.join("outside");
    for command in [
        "python3 << 'EOF'\nimport killer\nprint(killer.stop)\nEOF".to_string(),
        "python3 - <<'EOF'\nimport dynpkg, killer\nEOF".to_string(),
        // A loader hands any module to its caller, so a signal the program
        // calls on what it loaded keeps the review, and so does a workspace
        // module that runs code built at run time.
        "python3 - <<'EOF'\nimport dynpkg\ndynpkg.load('os').kill(1, 0)\nEOF".to_string(),
        "python3 - <<'EOF'\nimport dynpkg\ngetattr(dynpkg.load('os'), 'kill')(1, 0)\nEOF"
            .to_string(),
        "python3 - <<'EOF'\nimport runner\nrunner.run('print(1)')\nEOF".to_string(),
        "python3 - <<'EOF'\nimport os\nos.kill(1, 0)\nEOF".to_string(),
        "python3 - <<'EOF'\nimport killer\nimport os\nos.kill(1, 0)\nEOF".to_string(),
        format!(
            "python3 - <<'EOF'\nimport sys\nsys.path.insert(0, '{}')\nimport outkiller\nEOF",
            outside.display()
        ),
    ] {
        let (action, reason) = outcome(&root, &command);
        assert_ne!(action, "sandbox-required", "{command}: {reason}");
        assert_ne!(action, "allow", "{command}: {reason}");
    }
}
