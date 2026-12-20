#![cfg(unix)]

//! Glob operands of `stat`, `file`, a `du` summary and a plain `grep`
//! outside the workspace.
//!
//! `cat ~/work/ck-*/rust/notes.txt` and `ls -d ~/work/ck-*/rust/target` were
//! allowed, while `stat`, `file` and `du -sh` of the same patterns, and a
//! `grep -l` across a wildcard directory, were reviewed: their operands took
//! only literal paths or a leaf pattern. Each of them reports on the names
//! the shell hands it, so every match now takes the read proof `cat` takes
//! or, for a directory, the proof `ls -d` takes.

use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;

fn decision(home: &str, cwd: &str, harness: &str, command: &str) -> (bool, String) {
    let (action, reason) = decision_with_shell_home(home, home, cwd, harness, command);
    (action == "allow", reason)
}

fn decision_with_shell_home(
    home: &str,
    shell_home: &str,
    cwd: &str,
    harness: &str,
    command: &str,
) -> (String, String) {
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
    (result.minimum_action, result.reason_code)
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
        .join("../../target/metadata-glob-lookup-fixtures")
        .join(format!("{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    root
}

fn owner_only(home: &std::path::Path, directories: &[&str]) {
    use std::os::unix::fs::PermissionsExt;
    for directory in directories {
        std::fs::set_permissions(home.join(directory), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
}

#[test]
fn metadata_lookups_of_globs_outside_the_workspace_take_the_reader_proofs() {
    let root = fixture_root("lookups");
    for directory in [
        "home/work/ck-a/rust/target",
        "home/work/ck-b/rust/target",
        "home/work/site/items/parts",
        "home/links/ck-l",
        "home/.ssh",
        "home/app",
    ] {
        create_private_fixture_directory(&root, directory);
    }
    let root = std::fs::canonicalize(&root).unwrap();
    let home = root.join("home");
    owner_only(
        &home,
        &[
            "",
            "work",
            "work/ck-a",
            "work/ck-a/rust",
            "work/ck-a/rust/target",
            "work/ck-b",
            "work/ck-b/rust",
            "work/ck-b/rust/target",
            "work/site",
            "work/site/items",
            "work/site/items/parts",
            "links",
            "links/ck-l",
            "app",
        ],
    );
    for checkout in ["ck-a", "ck-b"] {
        std::fs::write(home.join(format!("work/{checkout}/rust/notes.txt")), "x\n").unwrap();
    }
    std::fs::write(home.join("work/ck-a/rust/.env"), "TOKEN=x\n").unwrap();
    for part in ["card.tsx", "list.tsx"] {
        std::fs::write(home.join("work/site/items/parts").join(part), "x\n").unwrap();
    }
    std::fs::write(home.join(".ssh/config"), "Host x\n").unwrap();
    std::os::unix::fs::symlink(home.join(".ssh"), home.join("links/ck-l/rust")).unwrap();
    std::os::unix::fs::symlink(home.join(".ssh"), home.join("work/site/items/keys")).unwrap();
    let home_text = home.to_str().unwrap();
    let cwd = home.join("app");
    let cwd = cwd.to_str().unwrap();
    for harness in ["codex", "omp", "claude-code", "qoder"] {
        for (command, allowed) in [
            ("stat ~/work/site/items/parts/*.tsx", true),
            ("stat -f \"%Sm %N\" ~/work/site/items/parts/*.tsx", true),
            ("stat -c %s ~/work/ck-*/rust/notes.txt", true),
            ("stat -L ~/work/ck-*/rust/notes.txt", true),
            ("file ~/work/site/items/parts/*.tsx", true),
            ("file ~/work/ck-*/rust/notes.txt", true),
            ("file -b -- ~/work/ck-*/rust/notes.txt", true),
            ("du -sh ~/work/ck-*/rust/target", true),
            ("du -s ~/work/ck-*/rust", true),
            ("du -sh ~/work/ck-*/rust/target 2>/dev/null | sort -h", true),
            ("grep -l x ~/work/ck-*/rust/notes.txt", true),
            ("grep -c x ~/work/*/rust/notes.txt", true),
            // Hidden names and links to key stores keep their review.
            ("stat ~/work/ck-*/rust/.env", false),
            ("file ~/work/ck-*/rust/.e*", false),
            ("grep -l x ~/work/ck-*/rust/.env", false),
            ("stat ~/.ss*/config", false),
            ("file ~/work/site/items/*", false),
            ("stat -L ~/work/site/items/*", false),
            ("du -sh ~/links/*/rust", false),
            ("du -sH ~/work/site/items/*", false),
            ("stat ~/links/*/rust/config", false),
            ("du -sh ~/*/ck-*/rust", false),
        ] {
            let (allow, reason) = decision(home_text, cwd, harness, command);
            assert_eq!(allow, allowed, "{harness}: {command} => {reason}");
        }
        // The shell expands `~` from another HOME, so no proof screened the
        // entries it reports on.
        let other = root.join("other-home");
        for command in [
            "stat ~/work/site/items/parts/*.tsx",
            "stat -c %s ~/work/ck-*/rust/notes.txt",
            "du -sh ~/work/ck-*/rust/target",
        ] {
            let (action, reason) =
                decision_with_shell_home(home_text, other.to_str().unwrap(), cwd, harness, command);
            assert_eq!(action, "review", "{harness}: {command} => {reason}");
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn metadata_lookups_keep_credential_names_hidden_walks_and_case_misses_reviewed() {
    let root = fixture_root("kept");
    for directory in [
        "home/work/ck-a/rust",
        "home/work/site/parts",
        "home/.cache/tool/v1/data",
        "home/app",
    ] {
        create_private_fixture_directory(&root, directory);
    }
    let root = std::fs::canonicalize(&root).unwrap();
    let home = root.join("home");
    owner_only(
        &home,
        &[
            "",
            "work",
            "work/ck-a",
            "work/ck-a/rust",
            "work/site",
            "work/site/parts",
            "app",
        ],
    );
    std::fs::write(home.join("work/ck-a/rust/credentials.txt"), "x\n").unwrap();
    std::fs::write(home.join("work/ck-a/rust/notes.txt"), "x\n").unwrap();
    std::fs::write(home.join("work/site/parts/card.tsx"), "x\n").unwrap();
    std::fs::write(home.join(".cache/tool/v1/data/blob"), "x\n").unwrap();
    let home_text = home.to_str().unwrap();
    let cwd = home.join("app");
    let cwd = cwd.to_str().unwrap();
    for harness in ["codex", "qoder"] {
        for (command, allowed) in [
            ("file ~/work/ck-*/rust/notes.txt", true),
            ("stat ~/work/site/parts/*.tsx", true),
            // A credential-named match takes the read proof, which refuses it.
            ("file ~/work/ck-*/rust/cred*.txt", false),
            ("stat ~/work/ck-*/rust/cred*.txt", false),
            // A summary walks below each match and names what it cannot read.
            ("du -sh ~/.cache/tool/v*/data", false),
            // The shell matches case exactly, so nothing matches and the
            // lookup would report on the working directory.
            ("du -s ~/work/site/parts/*.TSX", false),
            ("stat ~/work/site/parts/*.TSX", false),
            ("file ~/work/site/parts/*.TSX", false),
        ] {
            let (allow, reason) = decision(home_text, cwd, harness, command);
            assert_eq!(allow, allowed, "{harness}: {command} => {reason}");
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}
