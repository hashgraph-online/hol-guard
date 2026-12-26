#![cfg(unix)]

//! A listing glob that ends in `/` outside the workspace.
//!
//! `ls -d ~/work/*` was allowed and `ls -d ~/work/*/` was reviewed: the slash
//! left the leaf proof an empty pattern. The slash only keeps the matches that
//! are directories, so the listing is a subset of the bare pattern's and is
//! screened the same way. A matched link keeps the review, because the slash
//! makes `ls -l` and `du` follow it.

use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;

fn decision(home: &str, cwd: &str, harness: &str, command: &str) -> (bool, String) {
    decision_with_shell_home(home, home, cwd, harness, command)
}

/// The decision when Guard's home is `home` and the stamped shell HOME is `shell_home`.
fn decision_with_shell_home(
    home: &str,
    shell_home: &str,
    cwd: &str,
    harness: &str,
    command: &str,
) -> (bool, String) {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
        environment_digest: "0".repeat(64),
        home: Some(shell_home.to_owned()),
        git_config_no_system: true,
        ..Default::default()
    };
    let context = PathContext {
        literal_words: &[],
        guard_home: None,
        home_dir: Some(home),
        cwd: Some(cwd),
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
    };
    let result = evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        None,
        None,
        context,
        Some(&environment),
    );
    (result.minimum_action == "allow", result.reason_code)
}

/// Make the fixture independent of the process umask without changing it globally.
fn create_private_fixture_directory(root: &std::path::Path, directory: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = root.join(directory);
    std::fs::create_dir_all(&path).unwrap();
    for ancestor in path.ancestors().take_while(|path| *path != root) {
        std::fs::set_permissions(ancestor, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn fixture_root(tag: &str) -> std::path::PathBuf {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/leaf-glob-directory-fixtures")
        .join(format!("{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    root
}

#[test]
fn a_leaf_glob_ending_in_a_slash_lists_like_the_bare_glob() {
    let root = fixture_root("fixture");
    for directory in [
        "home/work/one",
        "home/work/two",
        "home/linked/plain",
        "home/.ssh",
        "home/app",
    ] {
        create_private_fixture_directory(&root, directory);
    }
    let root = std::fs::canonicalize(&root).unwrap();
    let home = root.join("home");
    // The proof refuses a group-writable directory, so a umask such as 002
    // must not decide the allow cases.
    owner_only(
        &home,
        &["", "work", "work/one", "work/two", "linked", "app"],
    );
    std::fs::write(home.join("work/notes.txt"), "notes\n").unwrap();
    std::fs::write(home.join(".ssh/config"), "Host x\n").unwrap();
    std::os::unix::fs::symlink(home.join(".ssh"), home.join("linked/keys")).unwrap();
    let home_text = home.to_str().unwrap();
    let cwd = home.join("app");
    let cwd = cwd.to_str().unwrap();
    for harness in ["codex", "omp", "claude-code"] {
        for (command, allowed) in [
            ("ls -d ~/work/*".to_owned(), true),
            ("ls -d ~/work/*/".to_owned(), true),
            ("ls ~/work/*/".to_owned(), true),
            ("ls -la ~/work/o*/".to_owned(), true),
            ("ls -d ~/work/*//".to_owned(), true),
            ("du -sh ~/work/*/".to_owned(), true),
            (format!("ls -d '{home_text}'/work/*/"), true),
            // The slash makes `ls -l` follow a matched link into what it names.
            ("ls -ld ~/linked/*/".to_owned(), false),
            ("du -sh ~/linked/*/".to_owned(), false),
            // The bare pattern's screens still hold.
            ("ls -d ~/.ss*/".to_owned(), false),
            ("ls -R ~/work/*/".to_owned(), false),
            ("ls -d ~/*/".to_owned(), false),
        ] {
            let (allow, reason) = decision(home_text, cwd, harness, &command);
            assert_eq!(allow, allowed, "{harness}: {command} => {reason}");
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// The slash makes `ls -l` and `du` follow a matched link, so the directory
/// the shell expands in must be the one screened, with no word another user
/// could swap for a link before the expansion.
#[test]
fn a_directories_only_glob_needs_a_directory_no_one_else_can_change() {
    use std::os::unix::fs::PermissionsExt;
    let root = fixture_root("stable");
    for directory in [
        "home/work/one",
        "home/shared/one",
        "home/group/inner/one",
        "home/app",
        "home/tilde/~/work/one",
        "home/loose/inner",
    ] {
        create_private_fixture_directory(&root, directory);
    }
    let root = std::fs::canonicalize(&root).unwrap();
    let home = root.join("home");
    owner_only(
        &home,
        &["", "work", "work/one", "app", "tilde", "tilde/~", "loose"],
    );
    let group_writable = std::fs::Permissions::from_mode(0o775);
    std::fs::set_permissions(home.join("shared"), group_writable.clone()).unwrap();
    std::fs::set_permissions(home.join("group"), group_writable.clone()).unwrap();
    std::fs::set_permissions(home.join("loose"), group_writable).unwrap();
    let home_text = home.to_str().unwrap();
    let app = home.join("app");
    let tilde = home.join("tilde");
    let loose_inner = home.join("loose/inner");
    let absolute = format!("ls -d '{home_text}'/work/*/");
    for harness in ["codex", "omp", "claude-code"] {
        for (cwd, command, allowed) in [
            (&app, "ls -d ~/work/*/", true),
            // Its group could plant a link among the matches.
            (&app, "ls -d ~/shared/*/", false),
            (&app, "du -sh ~/shared/*/", false),
            // Or swap a directory above the one listed.
            (&app, "ls -d ~/group/inner/*/", false),
            // A quoted `~` names the working directory's own `~` entry.
            (&tilde, "ls -d \"~\"/work/*/", false),
            (&tilde, "ls -d ~/work/*/", false),
            // Another user able to write the working directory, or one above
            // it, could add that `~` entry once this check has run.
            (&loose_inner, "ls -d \"~\"/work/*/", false),
            (&loose_inner, "ls -d ~/work/*/", false),
            // An absolute word does not read the working directory.
            (&loose_inner, absolute.as_str(), true),
        ] {
            let (allow, reason) = decision(home_text, cwd.to_str().unwrap(), harness, command);
            assert_eq!(allow, allowed, "{harness}: {command} => {reason}");
        }
        // `~` is the shell's HOME, so it must be the home screened here.
        let other = root.join("other");
        let (allow, reason) = decision_with_shell_home(
            home_text,
            other.to_str().unwrap(),
            app.to_str().unwrap(),
            harness,
            "ls -d ~/work/*/",
        );
        assert!(!allow, "{harness}: another shell HOME => {reason}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// The fixture sits in `/tmp`, which root owns with its sticky bit set, as a
/// Linux runner's or a developer's scratch checkout does.
#[test]
fn a_directories_only_glob_reads_through_a_root_sticky_directory() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::path::Path::new("/tmp").join(format!("hg-leaf-sticky-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for directory in ["home/work/one", "projects/app", "projects/shared"] {
        create_private_fixture_directory(&root, directory);
    }
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    let home = root.join("home");
    owner_only(&home, &["", "work", "work/one"]);
    owner_only(&root.join("projects"), &["", "app"]);
    // A sticky directory this user owns lets anyone add entries, and so may
    // gain the `~` entry a quoted word would read.
    std::fs::set_permissions(
        root.join("projects/shared"),
        std::fs::Permissions::from_mode(0o1777),
    )
    .unwrap();
    let home_text = home.to_str().unwrap();
    for harness in ["codex", "omp", "claude-code"] {
        for (cwd, allowed) in [
            (root.join("projects/app"), true),
            (root.join("projects/shared"), false),
            (std::path::PathBuf::from("/tmp"), false),
        ] {
            for command in ["ls -d ~/work/*/", "ls -1d ~/work/o*/ 2>&1 | head -20"] {
                let (allow, reason) = decision(home_text, cwd.to_str().unwrap(), harness, command);
                assert_eq!(
                    allow, allowed,
                    "{harness}: {command} in {cwd:?} => {reason}"
                );
            }
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

fn owner_only(home: &std::path::Path, directories: &[&str]) {
    use std::os::unix::fs::PermissionsExt;
    for directory in directories {
        std::fs::set_permissions(home.join(directory), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
}
