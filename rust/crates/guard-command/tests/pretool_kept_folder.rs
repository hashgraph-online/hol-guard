#![cfg(unix)]
//! A folder kept under a name is decided as the folder it names, and a plain
//! setting before a Git read leaves the read's own answer in place.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

/// A home holding one project, removed when the guard drops. The root stays
/// below the target directory: `$TMPDIR` on macOS resolves under
/// `/private/var`, which the sensitive-root screen rejects.
fn home() -> (tempfile::TempDir, PathBuf) {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/pretool-kept-folder");
    std::fs::create_dir_all(&parent).unwrap();
    let root = tempfile::Builder::new()
        .prefix("home-")
        .tempdir_in(parent)
        .unwrap();
    let home = root.path().join("home");
    let project = home.join("project");
    // `--show-toplevel` answers only for a folder Git takes as a repository.
    for part in ["objects", "refs"] {
        std::fs::create_dir_all(project.join(".git").join(part)).unwrap();
    }
    std::fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(project.join("README.md"), "# Fixture\n").unwrap();
    std::fs::write(project.join("src/a.md"), "a\n").unwrap();
    let home = std::fs::canonicalize(home).unwrap();
    (root, home)
}

fn action(home: &Path, command: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let cwd = home.join("project");
    let result = evaluate_pre_tool_envelope_with_execution_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    );
    format!("{} {}", result.minimum_action, result.reason_code)
}

#[test]
fn a_read_below_a_kept_folder_is_decided_as_the_folder() {
    let (_root, home) = home();
    let project = home.join("project");
    let project = project.to_str().unwrap();
    for command in [
        "R=$(pwd); git -C $R log -1 --oneline".to_owned(),
        "R=$(git rev-parse --show-toplevel); cat \"$R/README.md\"".to_owned(),
        "R=\"$(pwd)\" && ls \"$R\" && git -C \"$R\" status --short".to_owned(),
        format!("R={project}; cd \"$R\" && git status --short"),
        format!("cd {project}; R=$(pwd); git -C $R log -1"),
        format!("cd {project} && ls $PWD/src"),
        format!("cd {project}/src && ls \"$(dirname \"$PWD\")\""),
    ] {
        let action = action(&home, &command);
        assert!(action.starts_with("allow "), "{command}: {action}");
    }
}

#[test]
fn a_plain_setting_before_a_git_read_changes_nothing() {
    let (_root, home) = home();
    for command in [
        "export LABEL=nightly; git log -1 --oneline",
        "export LABEL=nightly STEP=2; git status --short",
        "LABEL=nightly STEP=2; git log -1 --oneline",
    ] {
        let action = action(&home, command);
        assert!(action.starts_with("allow "), "{command}: {action}");
    }
}

#[test]
fn a_setting_that_steers_git_keeps_its_stop() {
    let (_root, home) = home();
    for command in [
        "export GIT_DIR=/srv/other/.git; git log -1",
        "export LABEL=a GIT_EXTERNAL_DIFF=/srv/tools/show; git diff",
        "export LABEL=a GIT_PAGER=/srv/tools/show; git log -1",
        "export PAGER=/srv/tools/show; git log -1",
        "export HOME=/srv/other; git log -1",
        "export PATH=/srv/tools; git log -1",
        "LABEL=a GIT_CONFIG_GLOBAL=/srv/other/config; git log -1",
        "export LABEL=a > .git/config; git log -1",
        "export LABEL=a > .gitattributes; git diff",
        "export -f git; git log -1",
        "export LABEL=$(./next.sh); git log -1",
    ] {
        let action = action(&home, command);
        assert!(!action.starts_with("allow "), "{command}: {action}");
    }
}

#[test]
fn a_kept_folder_that_is_run_changed_or_replaced_keeps_its_stop() {
    let (_root, home) = home();
    let project = home.join("project");
    let project = project.to_str().unwrap();
    for command in [
        "R=$(pwd); $R/tool.sh".to_owned(),
        "R=$(pwd); rm -rf $R".to_owned(),
        "R=$(pwd); echo x > $R/.git/hooks/pre-commit".to_owned(),
        "R=$(pwd); git -C $R push --force origin main".to_owned(),
        "R=$(pwd); cat $R/.env".to_owned(),
        "pwd() { rm -rf src; }; R=$(pwd); ls $R".to_owned(),
        format!("cd {project}; R=$(pwd); rm -rf $R"),
        format!("cd {project}; R=$(pwd); git -C $R clean -fdx"),
        format!("cd {project}; export GIT_DIR=$(pwd)/x; git log -1"),
        format!("cd {project}/none; R=$(pwd); git -C $R log -1"),
        // The name is unset, or inherited, when the `cd` fails.
        format!("cd {project} && R=$(pwd); cat $R/README.md"),
        // A quoted separator does not end the skipped steps.
        format!("cd {project} && R=$(pwd) && printf 'ok || #' || cat \"$R/README.md\""),
    ] {
        let action = action(&home, &command);
        assert!(!action.starts_with("allow "), "{command}: {action}");
    }
}

/// The settings between the `cd` and the read do not hide the folder the
/// read runs in: its own configuration still decides.
#[test]
fn a_setting_after_a_cd_leaves_the_read_judged_in_that_folder() {
    let (_root, home) = home();
    let other = home.join("project/vendor");
    for part in ["objects", "refs"] {
        std::fs::create_dir_all(other.join(".git").join(part)).unwrap();
    }
    std::fs::write(other.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        other.join(".git/config"),
        "[diff]\n\texternal = ./show.sh\n",
    )
    .unwrap();
    let other = other.to_str().unwrap();
    for joined in ["; LABEL=a STEP=2;", " && LABEL=a STEP=2;", "; LABEL=a;"] {
        let command = format!("cd {other}{joined} git diff");
        let action = action(&home, &command);
        assert!(!action.starts_with("allow "), "{command}: {action}");
    }
}
