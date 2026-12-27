#![cfg(unix)]
//! Digest printers over files an agent has just built or downloaded.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A home holding one project with built artifacts beside its sources, and the
/// private key a digest has no business reaching. The root stays below the
/// target directory: `$TMPDIR` on macOS resolves under `/private/var`, which
/// the sensitive-root screen rejects.
fn home() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-digest-reads")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let home = root.join("home");
    let project = home.join("project");
    write(project.join("README.md"), "# Fixture\n");
    write(project.join("dist/app.whl"), "synthetic wheel\n");
    write(project.join("dist/app.tar.gz"), "synthetic archive\n");
    let digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    write(
        project.join("checksums.txt"),
        &format!("{digest}  dist/app.whl\n{digest} *dist/app.tar.gz\n"),
    );
    write(
        project.join("tagged.txt"),
        &format!("SHA256 (dist/app.whl) = {digest}\n"),
    );
    write(project.join("short.txt"), "0  dist/app.whl\n");
    write(
        project.join("key-list.txt"),
        &format!("{digest}  ../.ssh/id_ed25519\n"),
    );
    write(
        project.join("tilde-list.txt"),
        &format!("{digest}  ~/.ssh/id_ed25519\n"),
    );
    write(project.join("stdin-list.txt"), &format!("{digest}  -\n"));
    write(
        project.join("glob-list.txt"),
        &format!("{digest}  dist/*.whl\n"),
    );
    write(
        project.join("escaped-list.txt"),
        &format!("\\{digest}  dist/app\\nwhl\n"),
    );
    write(
        project.join("open-list.txt"),
        &format!("{digest}  dist/app.whl\n"),
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let open = project.join("open-list.txt");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o666)).unwrap();
    }
    std::os::unix::fs::symlink(
        project.join("checksums.txt"),
        project.join("linked-list.txt"),
    )
    .unwrap();
    // `shasum` keeps a carriage return or a trailing space in the name it opens.
    write(
        project.join("crlf-list.txt"),
        &format!("{digest}  dist/app.whl\r\n"),
    );
    write(
        project.join("spaced-list.txt"),
        &format!("{digest}  dist/app.whl \n"),
    );
    // A list in a directory anyone may write, reached through a link the
    // user owns.
    write(
        root.join("shared/list.txt"),
        &format!("{digest}  dist/app.whl\n"),
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let shared = root.join("shared");
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    }
    std::os::unix::fs::symlink(root.join("shared"), project.join("shared")).unwrap();
    // The reverse: a link to the project held in a directory anyone may
    // write, so another user could swap the link for one to another list.
    std::fs::create_dir_all(root.join("drop")).unwrap();
    std::os::unix::fs::symlink(&project, root.join("drop/view")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let drop = root.join("drop");
        std::fs::set_permissions(&drop, std::fs::Permissions::from_mode(0o777)).unwrap();
    }
    // The same link in a directory only the user may write.
    std::os::unix::fs::symlink(&project, root.join("view")).unwrap();
    write(home.join(".ssh/id_ed25519"), "SYNTHETIC KEY\n");
    std::fs::canonicalize(home).unwrap()
}

/// The decision both shell harnesses reach, or "mixed" when they differ.
fn shell(home: &Path, command: &str) -> String {
    shell_in_environment(home, command, None)
}

/// The same decision under a stamped environment that carries `names`.
fn shell_with_names(home: &Path, command: &str, names: &[&str]) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_default(),
        environment_names: names.iter().map(|name| (*name).to_owned()).collect(),
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    shell_in_environment(home, command, Some(&environment))
}

fn shell_in_environment(
    home: &Path,
    command: &str,
    environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> String {
    let project = home.join("project");
    let [omp, zcode] = ["omp", "zcode"].map(|harness| {
        evaluate_pre_tool_envelope_with_execution_context(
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
            environment,
        )
        .minimum_action
    });
    if omp == zcode {
        omp
    } else {
        format!("mixed: omp {omp}, zcode {zcode}")
    }
}

#[test]
fn digests_of_named_files_proceed() {
    let home = home();
    for command in [
        "shasum -a 256 dist/app.whl",
        "shasum -a256 dist/app.whl dist/app.tar.gz",
        "sha256sum dist/app.whl",
        "sha256sum --tag dist/app.whl",
        "sha256sum -- dist/app.whl",
        "md5sum README.md",
        "sha512sum -b dist/app.tar.gz",
        "sha1sum dist/app.whl dist/app.tar.gz",
        "cksum README.md",
        "sha256sum dist/app.whl | tail -1",
        "openssl dgst -sha256 dist/app.whl",
        "openssl dgst -sha256 -r dist/app.whl dist/app.tar.gz",
        "openssl dgst -sha3-256 -hex -- dist/app.whl",
        "openssl sha256 dist/app.whl",
        "openssl dgst -sha256 dist/app.whl 2>&1 | head -5",
        "cat dist/app.whl | openssl dgst -sha256",
        // `-c` opens each file the list names, and every name passes the
        // same screen an operand does.
        "sha256sum -c checksums.txt",
        "shasum -a 256 --check checksums.txt",
        "sha256sum --ignore-missing -c checksums.txt",
        "sha256sum --status --strict -c checksums.txt",
        "shasum -a 256 -c tagged.txt",
        "shasum -a 256 -c checksums.txt 2>&1 | tail -3",
    ] {
        // A clean stamp, so the verdict does not depend on whatever OpenSSL
        // variables the test runner happens to export.
        assert_eq!(
            shell_with_names(&home, command, &["PATH"]),
            "allow",
            "{command}"
        );
    }
}

#[test]
fn digests_that_reach_further_keep_their_review() {
    let home = home();
    for command in [
        // A check list the screen cannot follow or cannot trust to stay as
        // it read it: piped in, naming standard input, a wildcard, an escaped
        // or home-relative name, open to other writers, a link, or absent.
        "cat checksums.txt | sha256sum -c",
        "sha256sum -c -",
        "sha256sum -c short.txt",
        "sha256sum -c stdin-list.txt",
        "sha256sum -c glob-list.txt",
        "sha256sum -c escaped-list.txt",
        "sha256sum -c tilde-list.txt",
        "sha256sum -c open-list.txt",
        "sha256sum -c linked-list.txt",
        "sha256sum -c missing.txt",
        "sha256sum -c crlf-list.txt",
        "sha256sum -c spaced-list.txt",
        "sha256sum -c shared/list.txt",
        // The shell expands `~` from a `HOME` this screen has not matched.
        "sha256sum -c ~/project/checksums.txt",
        "sha256sum -c $LIST",
        // Check-only options outside a check stay unknown to the screen.
        "sha256sum --strict dist/app.whl",
        // The operand is a string the shell builds, not a path to screen.
        "md5 -s secret",
        "sha256sum $(cat checksums.txt)",
        // Nothing stands in for the operands the proof needs.
        "sha256sum",
        // BSD `md5 -p` copies standard input through, so a screened operand
        // does not cover everything the command prints.
        "md5 -p README.md",
        // `dgst` options that bring in a key, a secret or a library, or that
        // write a file, reach further than the operands the proof screened.
        "openssl dgst -sha256 -out digest.txt dist/app.whl",
        "openssl dgst -sha256 -sign key.pem dist/app.whl",
        "openssl dgst -sha256 -verify key.pem -signature sig dist/app.whl",
        "openssl dgst -sha256 -hmac secret dist/app.whl",
        "openssl dgst -sha256 -engine pkcs11 dist/app.whl",
        "openssl dgst -sha256 -rand README.md dist/app.whl",
        // Other subcommands are not digests.
        "openssl enc -aes-256-cbc -in dist/app.whl",
        "openssl rsa -in key.pem",
        "openssl dgst -sha256",
    ] {
        assert_eq!(shell(&home, command), "review", "{command}");
    }
}

/// The program opens the list along the path as written, so a link on that
/// path counts only when the directory holding it is closed to other users.
#[test]
fn a_list_reached_through_a_link_needs_the_link_held_closed() {
    let home = home();
    let root = home.parent().unwrap();
    let held = format!("sha256sum -c {}/view/checksums.txt", root.display());
    assert_eq!(shell(&home, &held), "allow", "{held}");
    let open = format!("sha256sum -c {}/drop/view/checksums.txt", root.display());
    assert_eq!(shell(&home, &open), "review", "{open}");
}

/// Once the shell's `HOME` is the declared home, `~/` names the list this
/// screen reads, and a doubled slash after it stays below that home.
#[test]
fn a_home_relative_list_proceeds_under_the_matched_home() {
    let home = home();
    for command in [
        "sha256sum -c ~/project/checksums.txt",
        "sha256sum -c ~//project/checksums.txt",
    ] {
        assert_eq!(shell_with_names(&home, command, &[]), "allow", "{command}");
    }
}

/// A private key is not a build artifact to fingerprint. Whether the secret
/// screens hold it at a review or block it outright is their call; the digest
/// proof must not let it through.
#[test]
fn digests_of_a_private_key_do_not_proceed() {
    let home = home();
    for command in [
        "shasum -a 256 ~/.ssh/id_ed25519",
        "sha256sum ~/.ssh/id_ed25519",
        "openssl dgst -sha256 ~/.ssh/id_ed25519",
        // A check list that names the key reaches it all the same.
        "sha256sum -c key-list.txt",
    ] {
        assert_ne!(shell(&home, command), "allow", "{command}");
    }
}

#[test]
fn an_inherited_openssl_configuration_keeps_the_digest_reviewed() {
    let home = home();
    let commands = [
        "openssl dgst -sha256 dist/app.whl",
        "openssl sha256 dist/app.whl",
        "cat dist/app.whl | openssl dgst -sha256",
    ];
    for command in commands {
        assert_eq!(
            shell_with_names(&home, command, &["PATH"]),
            "allow",
            "{command}"
        );
    }
    for name in [
        "OPENSSL_CONF",
        "OPENSSL_CONF_INCLUDE",
        "OPENSSL_MODULES",
        "OPENSSL_ENGINES",
    ] {
        for command in commands {
            assert_ne!(
                shell_with_names(&home, command, &["PATH", name]),
                "allow",
                "{name}: {command}"
            );
        }
        // The configuration only reaches `openssl`; other digest programs
        // keep their verdict.
        assert_eq!(
            shell_with_names(&home, "sha256sum dist/app.whl", &["PATH", name]),
            "allow",
            "{name}"
        );
    }
}
