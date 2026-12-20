#![cfg(unix)]
//! `ls` of a home glob such as `~/.nvm/versions/node/*/bin`, which an agent
//! types when it does not know the installed version. The glob lists what
//! `ls` of every path it matches lists, so it takes that listing's screen.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A home with two installed Node versions, a key, and a version entry that
/// is a link to the key folder. The root stays below the target directory:
/// `$TMPDIR` on macOS resolves under `/private/var`, which the sensitive-root
/// screen rejects.
fn home() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-home-listing-glob")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let home = root.join("home");
    write(home.join("project/README.md"), "# Fixture\n");
    for version in ["v24.0.0", "v25.2.1"] {
        write(
            home.join(format!(".nvm/versions/node/{version}/bin/node")),
            "\u{7f}ELF inert node\n",
        );
        write(
            home.join(format!(".nvm/versions/node/{version}/bin/inert-pkg")),
            "#!/usr/bin/env node\n",
        );
    }
    write(home.join(".cargo/bin/tool"), "\u{7f}ELF inert program\n");
    write(home.join(".ssh/id_ed25519"), "INERT KEY\n");
    write(home.join(".ssh/config"), "Host example\n");
    write(
        home.join(".fnm/node-versions/v24.0.0/installation/bin/node"),
        "\n",
    );
    write(
        home.join(".fnm/node-versions/.hidden/installation/bin/node"),
        "\n",
    );
    std::fs::create_dir_all(home.join(".volta/tools/image/node")).unwrap();
    symlink(
        "../../../../.ssh",
        home.join(".volta/tools/image/node/v24.0.0"),
    )
    .unwrap();
    std::fs::canonicalize(home).unwrap()
}

/// The decision each shell harness reaches when Guard's home is `home` and
/// the stamped shell HOME is `shell_home`.
fn decisions(home: &Path, shell_home: &Path, command: &str) -> [(&'static str, String); 2] {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
        environment_digest: "0".repeat(64),
        home: Some(shell_home.to_str().unwrap().to_owned()),
        git_pager_disabled: false,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: true,
        ..Default::default()
    };
    let project = home.join("project");
    ["omp", "zcode"].map(|harness| {
        let action = evaluate_pre_tool_envelope_with_execution_context(
            harness,
            "PreToolUse",
            &json!({"tool_name": "bash", "tool_input": {"command": command}}),
            None,
            None,
            PathContext {
                literal_words: &[],
                guard_home: None,
                home_dir: home.to_str(),
                cwd: project.to_str(),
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
            Some(&environment),
        )
        .minimum_action;
        (harness, action)
    })
}

fn assert_allowed(home: &Path, shell_home: &Path, command: &str) {
    for (harness, action) in decisions(home, shell_home, command) {
        assert_eq!(action, "allow", "{harness}: {command}");
    }
}

fn assert_not_allowed(home: &Path, shell_home: &Path, command: &str) {
    for (harness, action) in decisions(home, shell_home, command) {
        assert_ne!(action, "allow", "{harness}: {command}");
    }
}

#[test]
fn a_version_glob_lists_like_its_matches() {
    let home = home();
    let root = home.to_str().unwrap();
    // The typed-out listing is admitted, so the glob must be.
    assert_allowed(&home, &home, "ls ~/.nvm/versions/node/v25.2.1/bin");
    for command in [
        "ls ~/.nvm/versions/node/*/bin".to_owned(),
        "ls -la ~/.nvm/versions/node/v2*/bin".to_owned(),
        "ls ~/.nvm/versions/node/*/bin | grep -i inert".to_owned(),
        format!("ls {root}/.nvm/versions/node/*/bin"),
        // The listed word is a program each installed version ships.
        "ls ~/.nvm/versions/node/*/bin/node".to_owned(),
        "ls -l ~/.nvm/versions/node/*/bin/inert-pkg".to_owned(),
    ] {
        assert_allowed(&home, &home, &command);
    }
}

#[test]
fn a_glob_that_reaches_a_listing_the_typed_paths_would_not_keeps_review() {
    let home = home();
    for command in [
        // A version entry that is a link into the key folder.
        "ls ~/.volta/tools/image/node/*",
        "ls ~/.volta/tools/image/node/*/config",
        // A hidden version entry `dotglob` would hand over.
        "ls ~/.fnm/node-versions/*/installation/bin",
        // Matches a credential folder.
        "ls ~/.s*",
        "ls ~/.ss?/",
        // `ls -R` walks every match.
        "ls -R ~/.nvm/versions/node/*/bin",
        // A pattern that matches nothing.
        "ls ~/.nvm/versions/node/v9*/bin",
        "ls ~/.nvm/versions/node/**/bin",
        "ls ~/.nvm/versions/node/../../.ssh/*",
    ] {
        assert_not_allowed(&home, &home, command);
    }
    // `~` is the shell's HOME, which differs here.
    let other = home.join("project");
    assert_not_allowed(&home, &other, "ls ~/.nvm/versions/node/*/bin");
}

/// Entries beside the matched directories that a middle pattern component
/// can never expand through, and a tree of many repositories where only a few
/// hold the listed word.
fn crowded_home() -> PathBuf {
    let home = home();
    write(home.join(".nvm/versions/node/.DS_Store"), "\0");
    write(home.join(".nvm/versions/node/notes.txt"), "notes\n");
    write(home.join(".nvm/versions/node/server.pem"), "INERT KEY\n");
    for index in 0..40 {
        let repository = home.join(format!("code/repo-{index:02}"));
        write(repository.join("src/lib.rs"), "\n");
        if index < 3 {
            write(repository.join("rust/Cargo.toml"), "[package]\n");
        }
    }
    write(home.join("code/.DS_Store"), "\0");
    write(home.join("code/deploy-key.pem"), "INERT KEY\n");
    write(home.join("shared/team/bin/tool"), "\n");
    write(home.join("team/open/bin/tool"), "\n");
    write(home.join("group/shared/bin/tool"), "\n");
    write(home.join("open-root/projects/repo/rust/Cargo.toml"), "\n");
    write(home.join("open-root/projects/notes.txt"), "\n");
    std::fs::set_permissions(
        home.join("open-root"),
        std::os::unix::fs::PermissionsExt::from_mode(0o777),
    )
    .unwrap();
    std::fs::set_permissions(
        home.join("group/shared"),
        std::os::unix::fs::PermissionsExt::from_mode(0o775),
    )
    .unwrap();
    std::fs::set_permissions(
        home.join("team/open"),
        std::os::unix::fs::PermissionsExt::from_mode(0o777),
    )
    .unwrap();
    std::fs::set_permissions(
        home.join("shared"),
        std::os::unix::fs::PermissionsExt::from_mode(0o777),
    )
    .unwrap();
    home
}

#[test]
fn a_file_beside_the_matched_directories_does_not_stop_the_listing() {
    let home = crowded_home();
    for command in [
        "ls ~/.nvm/versions/node/*/bin",
        "ls -1 ~/.nvm/versions/node/*/bin 2>&1 | head -30",
        "ls -d ~/code/*/rust",
        "ls ~/code/repo-*/rust",
        "ls -d ~/code/*/rust 2>/dev/null | head -3",
        // A listed regular file lists as the same `ls` of each typed path.
        "ls ~/code/*/rust/Cargo.toml",
    ] {
        assert_allowed(&home, &home, command);
    }
}

#[test]
fn a_crowded_glob_still_refuses_links_hidden_directories_and_shared_roots() {
    let home = crowded_home();
    for command in [
        // Forty listed directories exceed the bound on what is listed.
        "ls -d ~/code/*/src",
        // A pattern as the last word lists the key file itself.
        "ls ~/code/*",
        "ls ~/.volta/tools/image/node/*/config",
        "ls ~/.fnm/node-versions/*/installation/bin",
        // Another user may plant a link in a directory anyone can write.
        "ls ~/shared/*/bin",
        // A matched directory anyone may write, where the word below it could
        // become a link after the check.
        "ls ~/team/*/bin",
        // A matched directory its group may write.
        "ls ~/group/*/bin",
        // A literal prefix directory anyone may write, above the pattern.
        "ls ~/open-root/projects/*/rust",
    ] {
        assert_not_allowed(&home, &home, command);
    }
}
