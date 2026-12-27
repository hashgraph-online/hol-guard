//! A program that only mentions a protected word after a leading `cd`: the
//! sandbox takes it only when the one folder it may move to is known, plain
//! and inside the project, and its files are plain from both folders.
use super::tests::{fed, project};
use crate::pretool::workspace_contained_tests::{controls, host, workspace, CONTAINED};
use guard_contracts::GuardExecutionEnvironmentV1;
use std::path::Path;

/// The verdict when the harness reported a shell exporting `exported`, or
/// reported no environment at all.
fn outcome(root: &Path, command: &str, exported: Option<&[&str]>) -> (String, String) {
    let home = root.parent().unwrap().to_str().unwrap().to_owned();
    let environment = exported.map(|names| GuardExecutionEnvironmentV1 {
        home: Some(home.clone()),
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        environment_names: names.iter().map(|name| (*name).to_owned()).collect(),
        ..Default::default()
    });
    let result = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        crate::pretool::PathContext {
            literal_words: &[],
            guard_home: None,
            home_dir: Some(&home),
            cwd: root.to_str(),
            cdpath_unset: false,
            rustup_override_absent: false,
            go_toolchain_inert: false,
            cargo_config_inert: false,
            cargo_compiler_inert: false,
            npm_config_inert: false,
            pip_config_inert: false,
            python_environment_inert: false,
            perl_environment_inert: false,
            shell_home_matches: false,
            ripgrep_config_absent: false,
            gem_config_absent: false,
            http_config_absent: false,
            openssl_config_absent: false,
            ffreport_absent: false,
            psql_environment: Default::default(),
            creates_nothing: false,
        },
        environment.as_ref(),
    );
    (result.reason_code, result.minimum_action)
}

fn runs(root: &Path, command: &str, exported: Option<&[&str]>) {
    let (reason, action) = outcome(root, command, exported);
    if host() {
        assert_eq!(
            (reason.as_str(), action.as_str()),
            (CONTAINED, "sandbox-required"),
            "{command} {exported:?}"
        );
    }
}

fn asks(root: &Path, command: &str, exported: Option<&[&str]>) {
    let (reason, action) = outcome(root, command, exported);
    assert_ne!(reason, CONTAINED, "{command} {exported:?}");
    assert!(
        !matches!(action.as_str(), "allow" | "sandbox-required"),
        "{command} {exported:?}: {reason} {action}"
    );
}

/// `program` alone raises the credential-word review, so a stop below is never
/// the answer to a command nothing was wrong with.
fn mentions(root: &Path, program: &str) {
    let result = crate::pretool::evaluate_pre_tool_envelope(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": program}, "cwd": root}),
    );
    assert_eq!(
        result.reason_code, "native_sensitive_access_review",
        "{program}"
    );
}

/// `program` behind `lead`, joined the ways a shell may join them.
fn asks_after(root: &Path, lead: &str, program: &str) {
    mentions(root, program);
    for command in [
        format!("{lead} && {program}"),
        format!("{lead}; {program}"),
        format!("{lead}\n{program}"),
    ] {
        asks(root, &command, Some(&[]));
        asks(root, &command, None);
    }
}

#[test]
fn a_cd_that_leaves_the_project_asks() {
    let project = project("credential-cd-outside");
    let other = workspace("credential-cd-other", true);
    std::fs::write(other.join("page.txt"), "plain\n").unwrap();
    std::os::unix::fs::symlink(&other, project.0.join("away")).unwrap();
    std::fs::create_dir_all(project.0.join("src/inner")).unwrap();
    let quiet = fed("print('secret')");
    let opens = fed("print('secret', open('page.txt').read())");
    runs(&project.0, &format!("cd ./src && {quiet}"), None);
    for lead in [
        "cd ./away".to_owned(),
        format!("cd {}", project.0.join("away").display()),
        format!("cd {}", other.display()),
        "cd ..".to_owned(),
        "cd ./..".to_owned(),
        "cd ./src/..".to_owned(),
        "cd ./src/../..".to_owned(),
        "cd /".to_owned(),
        "cd /tmp".to_owned(),
        "cd".to_owned(),
        "cd -".to_owned(),
        "cd +1".to_owned(),
        "cd ~".to_owned(),
    ] {
        asks_after(&project.0, &lead, &quiet);
        asks_after(&project.0, &lead, &opens);
    }
    std::fs::remove_dir_all(&other).unwrap();
}

#[test]
fn a_cd_to_a_protected_or_missing_folder_asks() {
    let project = project("credential-cd-missing");
    std::fs::create_dir_all(project.0.join("secrets")).unwrap();
    std::os::unix::fs::symlink("secrets", project.0.join("plain")).unwrap();
    let quiet = fed("print('secret')");
    runs(&project.0, &format!("cd ./src && {quiet}"), None);
    for lead in [
        "cd ./nowhere",
        "cd ./src/nowhere",
        "cd ./src/login.py",
        "cd ./docs/dangling.txt",
        "cd ./secrets",
        "cd ./plain",
        "cd ''",
    ] {
        asks_after(&project.0, lead, &quiet);
    }
}

#[test]
fn a_bare_folder_name_needs_a_shell_without_cdpath() {
    let project = project("credential-cd-cdpath");
    std::fs::create_dir_all(project.0.join(".github")).unwrap();
    let quiet = fed("print('secret')");
    for folder in ["src", ".github"] {
        let command = format!("cd {folder} && {quiet}");
        runs(&project.0, &command, Some(&["PATH"]));
        asks(&project.0, &command, Some(&["PATH", "CDPATH"]));
        asks(&project.0, &command, None);
        for lead in [
            format!("CDPATH=docs cd {folder}"),
            format!("CDPATH=docs; cd {folder}"),
            format!("export CDPATH=docs && cd {folder}"),
        ] {
            asks_after(&project.0, &lead, &quiet);
        }
    }
    // `./` never looks at the search path.
    runs(
        &project.0,
        &format!("cd ./src && {quiet}"),
        Some(&["PATH", "CDPATH"]),
    );
}

#[test]
fn a_name_must_be_plain_from_both_folders() {
    let project = project("credential-cd-both");
    let root = &project.0;
    for folder in ["src/docs", "src/data", "data"] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }
    let link = |at: &str, to: &str| std::os::unix::fs::symlink(to, root.join(at)).unwrap();
    // Plain where the session is, protected where the `cd` leads.
    std::fs::write(root.join("data/linked.txt"), "plain\n").unwrap();
    link("src/data/linked.txt", "../../config/secret.txt");
    std::fs::write(root.join("data/second.txt"), "plain\n").unwrap();
    std::fs::hard_link(
        root.join("config/secret.txt"),
        root.join("src/data/second.txt"),
    )
    .unwrap();
    link("src/data/only.txt", "../../config/secret.txt");
    // Protected where the session is, plain where the `cd` leads.
    std::fs::write(root.join("src/docs/linked.txt"), "plain\n").unwrap();
    std::fs::write(root.join("src/docs/second.txt"), "plain\n").unwrap();
    // Plain in both.
    std::fs::write(root.join("data/page.txt"), "plain\n").unwrap();
    std::fs::write(root.join("src/data/page.txt"), "plain\n").unwrap();

    let opens = |path: &str| fed(&format!("print('secret', open('{path}').read())"));
    runs(root, &opens("data/linked.txt"), None);
    runs(
        root,
        &format!("cd ./src && {}", opens("data/page.txt")),
        None,
    );
    for path in [
        "data/linked.txt",
        "data/second.txt",
        "data/only.txt",
        "docs/linked.txt",
        "docs/second.txt",
    ] {
        asks_after(root, "cd ./src", &opens(path));
        asks_after(
            root,
            "cd ./src",
            &format!("cat {path} && {}", fed("print('secret')")),
        );
    }
}

#[test]
fn a_second_cd_asks() {
    let project = project("credential-cd-twice");
    let root = &project.0;
    std::fs::create_dir_all(root.join("src/docs")).unwrap();
    let quiet = fed("print('secret')");
    let opens = fed("print('secret', open('linked.txt').read())");
    for lead in [
        "cd ./src && cd ./docs",
        "cd ./src; cd ./docs",
        // The second `cd` starts from the project here, not from `src`.
        "cd ./src | cd ./docs",
        "cd ./src || cd ./docs",
        "cd ./nowhere; cd ./docs",
        "cd ./src && cd ..",
        "cd ./src && cd ../config",
        "cd ./src && cd ./src",
    ] {
        asks_after(root, lead, &quiet);
        asks_after(root, lead, &opens);
    }
    // Nor may one stand after the program or a plain step.
    asks(root, &format!("echo a && cd ./src && {quiet}"), None);
    asks(
        root,
        "python3 -c \"print('secret')\" && cd ./config && cat secret.txt",
        None,
    );
}
